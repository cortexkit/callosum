use super::*;
use crate::{
    account_deletion::ACCOUNT_DELETION_CAPABILITY,
    approvals::DEVICE_APPROVAL_CAPABILITY,
    capabilities::update_device_capabilities,
    internet::{connect_websocket, WebSocketConnectError},
    work::Work,
};
use cortexkit_tls::Fault;
use fed_core::rdv::lower_pubkey_initiates;
use fed_core::rdv::message::{CandidateKind, MAX_REGISTRY_CAPABILITIES};
use fed_core::time::{now_ms as unix_now_ms, LastHeard, SleepClock, SystemSleepClock};

/// One consistent snapshot of the bearer and its account signing pin.
pub struct ControlCredential {
    /// The active device bearer.
    pub device_token: String,
    /// The signing key against which to verify the service's signed frames.
    pub account_signing_key: AccountSigningKeyPin,
}

/// Synchronous credential source. The engine calls it on the blocking pool.
pub trait ControlCredentials: Send + Sync + 'static {
    /// Read the active bearer and its pin together. A login must not be able to
    /// change one without changing the other in this snapshot.
    ///
    /// To park control and scheduled renewal before the device joins an account,
    /// return [`ControlError::NotEnrolled`] and implement `enrollment_changes`.
    /// Return a credential error instead if a previously installed bearer is
    /// missing or unreadable. Report pending approval via `waiting_for_approval`.
    fn credential(&self) -> Result<ControlCredential, ControlError>;

    /// Subscribe to changes in the active credential or pending enrollment.
    /// Notify after publication; the engine re-reads both and ends an open
    /// session if the credential binding changed or approval now blocks it.
    /// Without a receiver, an unenrolled engine stays parked until shutdown, and
    /// one whose pinned signing key didn't match ends.
    fn enrollment_changes(&self) -> Option<watch::Receiver<()>> {
        None
    }

    /// Read the current device bearer when watching for an interactive login.
    fn current_token(&self) -> Result<String, ControlError> {
        self.credential().map(|credential| credential.device_token)
    }

    /// Whether pending approval should defer connection attempts. A read error
    /// leaves the gate unknown and must not permit dialing with an old bearer.
    fn waiting_for_approval(&self) -> Result<bool, ControlError> {
        Ok(false)
    }
}

/// Connection health observed by the host. A connected socket must still
/// receive and apply its signed snapshot before sequenced updates can proceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlStatus {
    /// This device has not joined an account and is not waiting for approval.
    NotEnrolled,
    /// The local enrollment is still pending.
    WaitingForApproval,
    /// Hello was sent and reconnect preparation finished.
    Connected,
    /// The control socket is not connected.
    Unreachable,
    /// The proxy prevented two or more consecutive connections. [`Fault::Other`]
    /// means that the proxy that is set can't be used: its address can't be
    /// understood, its kind isn't supported, or it doesn't answer as a proxy.
    ProxyFault(Fault),
    /// Only on Android: the app hasn't told the library yet which proxy the
    /// network has, so nothing is connected. It goes on by itself after
    /// [`provide_proxy`](crate::provide_proxy).
    ProxyNotProvided,
    /// The service or local credential repeatedly refused a connection.
    Refused,
    /// This library and the service share no version of their protocol. The
    /// loop goes on, because the service may speak an older version again.
    /// Reported at the first refusal.
    NoCommonVersion(OlderSide),
    /// The pinned signing key did not match. Nothing connects until
    /// [`ControlCredentials::enrollment_changes`] reports a change; without a
    /// receiver from it, the loop has stopped.
    AccountKeyMismatch,
}

#[derive(Default)]
struct ProxyFaults {
    previous: Option<Fault>,
    reported: Option<Fault>,
}

impl ProxyFaults {
    /// A single failed proxy connection can happen when the network changes.
    /// Show the cause after two attempts, until an attempt ends another way.
    fn observe(&mut self, fault: Option<Fault>) -> Option<Fault> {
        let report = fault.filter(|_| self.previous.is_some());
        self.previous = fault;
        self.reported = report;
        report
    }
}

/// Integration callbacks for a single control engine. The engine owns all
/// sequencing and wire writes; callbacks receive parsed, authenticated events
/// and must not write to the socket. Methods that use a synchronous store must
/// invoke it on the blocking pool and await its result.
#[async_trait]
pub trait ControlHooks: Send + Sync {
    /// Host-owned watch value containing the current advertisement.
    type Candidates: CandidateAdvertisement;

    /// Fence serving authority before a new connection attempt, returning a
    /// host-specific generation to pass to `commit_reconnect`.
    fn begin_reconnect(&self) -> u64 {
        0
    }

    /// A host can observe an intervening sign-in even if the current credential
    /// matches the one on the socket again. That socket needs a fresh snapshot.
    fn needs_account_reconnect(&self) -> bool {
        false
    }

    /// Durably prepare the host for the new snapshot before reporting Connected.
    async fn commit_reconnect(&self, _generation: u64) -> Result<(), ControlError> {
        Ok(())
    }

    /// Observe a connection health transition.
    fn status(&self, _status: ControlStatus) {}

    /// The service closed the connection because another one has signed in with
    /// this device's key (close code 4002). Once can be this device itself, whose
    /// former connection the network had lost. Again and again means that a
    /// second device has the same key, for example a copy of this one, and that
    /// the two push each other off for as long as both run. The engine goes on
    /// connecting as after any other end.
    fn superseded(&self) {}

    /// Observe whether the local credential is usable.
    fn credential_error(&self, _invalid: bool) {}

    /// Observe closure of the host candidate producer; its last value remains live.
    fn candidate_producer_closed(&self) {}

    /// Apply an authenticated registry update before any dependent write.
    async fn apply_registry(
        &self,
        account_binding: Option<&str>,
        local_key: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), ControlError>;

    /// Whether the removal of this peer that [`Self::apply_registry`] has just
    /// taken in still counts. A device that was offline gets the account's list
    /// first and an old removal after it, also for a peer that has joined again
    /// since. If the host can't tell, the removal counts.
    async fn removal_counts(&self, _peer: PublicKey) -> bool {
        true
    }

    /// Publish a row already committed by the snapshot transaction to the host.
    async fn snapshot_row_committed(&self, _row: &RegistryRow) {}

    /// A locally configured peer name for diagnostics, if any.
    fn peer_name(&self, _peer: PublicKey) -> &str {
        "unconfigured"
    }

    /// React to this device's signed capability list, if serving.
    fn self_capabilities(
        &self,
        _capabilities: &[String],
        _config: &RendezvousConfig,
        _bearer: &str,
        _shutdown: &CancellationToken,
    ) {
    }

    /// Enable delivery of deletion notices to [`Self::notice`]. The engine
    /// also advertises `account-deletion-v1` if it is missing from this device's
    /// signed capability list.
    fn account_deletion_notices(&self) -> bool {
        false
    }

    /// Whether this program can add computers by code. Only then does the service say that
    /// the account may. An app that approves returns `true` only if it offers the way just
    /// when a computer of the account has `added-vouch-v1` in its capabilities.
    fn can_add_computers_by_code(&self) -> bool {
        false
    }

    /// Each new connection says whether the account may add computers by code. The
    /// service makes all connections anew when that changes, so a host never has to ask.
    fn adding_computers_by_code(&self, _account: &str, _offered: bool) {}

    /// Opt in to signed removal origin on this host's control connections.
    fn accepts_tombstone_self(&self) -> bool {
        false
    }

    /// Announce `device-approval-v1` for this device, so that the service sends its
    /// approval, removal and account-merge notices to [`Self::notice`]. Without it they
    /// reach the person in other ways only.
    ///
    /// Return `true` only if `notice` stores all three families: the one capability asks for
    /// all of them, and a notice without a receipt comes again on every connection.
    fn device_approval_notices(&self) -> bool {
        false
    }

    /// Persist or apply an authenticated notice. Return `true` to send its
    /// receipt only after committing its durable seen-mark.
    async fn notice(
        &self,
        _binding: Option<&str>,
        _payload: SignedPayload,
    ) -> Result<bool, ControlError> {
        Ok(false)
    }

    /// An authenticated account has permanently lost cloud access. Return
    /// `true` only after fencing that account's credential, to keep watching
    /// for a new sign-in. By default the control runner ends.
    async fn terminal(&self, _account: &str, _reason: TerminalReason) -> bool {
        false
    }

    /// The service said that this device was removed from its account. `bearer`
    /// is the credential it was asked about: a host that signs out must leave a
    /// credential installed meanwhile alone, even for the same account. Return
    /// `true` once no credential is left, to keep watching for a new sign-in.
    /// After `false`, the runner goes on as it does after any other refusal. By
    /// default this reports [`TerminalReason::DeviceRemoved`] to
    /// [`Self::terminal`]. It is called once for each removal the service reports.
    async fn device_removed(&self, account: &str, _bearer: &str) -> bool {
        self.terminal(account, TerminalReason::DeviceRemoved).await
    }

    /// As [`Self::device_removed`], and the service said that another computer took
    /// this one's place. Called instead of it, and only on a computer. By default
    /// it's an ordinary removal.
    async fn device_replaced(
        &self,
        account: &str,
        bearer: &str,
        _by: &crate::renewal::ReplacedBy,
    ) -> bool {
        self.device_removed(account, bearer).await
    }

    /// Another copy used this device's own key to take over its account entry.
    async fn device_copy_replaced(
        &self,
        account: &str,
        bearer: &str,
        by: crate::device_copy::SameKeyReplacement,
    ) -> bool {
        self.device_replaced(
            account,
            bearer,
            &crate::renewal::ReplacedBy {
                name: None,
                at_ms: by.at_ms,
            },
        )
        .await
    }

    /// Read pending device-joined acknowledgments in publication order.
    async fn ack_outbox(&self) -> Result<Vec<String>, ControlError> {
        Ok(Vec::new())
    }

    /// Signals a committed local insert. The store is still authoritative and
    /// the control session checks for writes from other processes every five minutes.
    fn ack_outbox_changes(&self) -> Option<watch::Receiver<u64>> {
        None
    }

    /// Ask whether to keep the retry timer armed after persisting a receipt.
    async fn has_pending_join_acks(&self) -> Result<bool, ControlError> {
        Ok(!self.ack_outbox().await?.is_empty())
    }

    /// Decide whether this peer may exchange serving candidates now. `offer`
    /// distinguishes a new inbound offer from an accept or deferred handoff.
    async fn candidate_exchange_allowed(&self, _peer: PublicKey, _offer: bool) -> bool {
        false
    }

    /// Whether this peer is paired, so that asking it for its addresses makes
    /// sense. An unpaired peer drops the request, and the service allows a
    /// device only ten requests a minute. Read from memory, without waiting:
    /// the answer grants nothing.
    fn asks_for_candidates(&self, _peer: PublicKey) -> bool {
        true
    }

    /// Whether a deferred candidate handoff has room in its destination queue.
    fn live_candidates_send_ready(&self, _peer: PublicKey) -> bool {
        false
    }

    /// Try to hand candidates to the serving runtime without blocking. `false`
    /// retains the handoff for a later admission check and retry.
    fn try_live_candidates(&self, _peer: PublicKey, _candidates: Vec<Candidate>) -> bool {
        true
    }

    /// Recheck authority just before sending a queued relay open. A read error
    /// must refuse. This step never grants permission to redeem the response.
    async fn before_relay_open(&self, peer: PublicKey) -> Result<(), RelayControlError>;

    /// Attach local receipt metadata before the grant waiter can observe it.
    /// Return `NotEnrolled` if the grant's account is no longer current, so
    /// only that open is refused. Other errors stop the control session.
    async fn capture_relay_attempt(
        &self,
        ticket: RelayGrantTicket,
    ) -> Result<RelayGrantTicket, ControlError> {
        Ok(ticket)
    }

    /// Handle the target side's unsolicited grant. The default drops it.
    async fn unsolicited_grant(&self, _ticket: RelayGrantTicket) {}
}

/// Runs a single account control connection, reconnecting with backoff. A
/// caller must not run another controller with the same device identity.
pub struct ControlClient<'a, H> {
    config: &'a RendezvousConfig,
    identity: &'a dyn IdentityProvider,
    signer: &'a dyn CloudSigner,
    credentials: Arc<dyn ControlCredentials>,
    host: &'a H,
    shutdown: &'a CancellationToken,
    device_copy: Option<crate::device_copy::DeviceCopy>,
    /// Always true except on Android, so tests replace it.
    pub(crate) proxy_setting_known: fn() -> bool,
}

impl<'a, H: ControlHooks> ControlClient<'a, H> {
    /// Configure the account's control endpoint, local providers and integration hooks.
    pub fn new(
        config: &'a RendezvousConfig,
        identity: &'a dyn IdentityProvider,
        signer: &'a dyn CloudSigner,
        credentials: Arc<dyn ControlCredentials>,
        host: &'a H,
        shutdown: &'a CancellationToken,
    ) -> Self {
        Self {
            config,
            identity,
            signer,
            credentials,
            host,
            shutdown,
            device_copy: None,
            proxy_setting_known: cortexkit_tls::proxy::setting_known,
        }
    }

    /// Attach an optional copy header to each WebSocket upgrade request.
    pub fn with_device_copy(mut self, copy: Option<crate::device_copy::DeviceCopy>) -> Self {
        self.device_copy = copy;
        self
    }

    /// Run until cancellation, a pinned account-key mismatch if the credentials
    /// have no [`enrollment_changes`](ControlCredentials::enrollment_changes) to
    /// wait for, or an account deletion not handled by the host. A removal of this device is reported to
    /// the host and never ends the run by itself. Pass `None`
    /// for candidates on a dial-only device; it will not publish addresses or
    /// send candidate exchange requests. Cancel and await this future to let
    /// in-progress registry commits finish before reopening the store. Dropping
    /// it stops the socket but does not wait for a running store operation.
    /// On normal exit, this waits for blocking credential work started by its
    /// timer or its expired-token recovery. Other renewal callers are unaffected.
    pub async fn run(
        &self,
        renewal: &Renewal,
        relay_requests: &mut RelayControlReceiver,
        mut candidates: Option<&mut watch::Receiver<H::Candidates>>,
    ) {
        let mut deleted_accounts = renewal.deleted_account_changes();
        deleted_accounts.mark_changed();
        let mut withdrawals = renewal.withdrawals();
        withdrawals.mark_changed();
        loop {
            let stop = self.shutdown.child_token();
            let client = ControlClient {
                shutdown: &stop,
                credentials: Arc::clone(&self.credentials),
                device_copy: self.device_copy.clone(),
                ..*self
            };
            let (renewal_enabled, enabled) = watch::channel(false);
            let reactive_work = Arc::new(Work::default());
            let control = client.reconnect(
                renewal,
                relay_requests,
                candidates.as_deref_mut(),
                &renewal_enabled,
                &reactive_work,
            );
            let scheduled = renewal.run_scheduled(&stop, Some(enabled));
            tokio::pin!(control);
            tokio::pin!(scheduled);
            let mut signed_out = false;
            let deleted_account = loop {
                tokio::select! {
                    biased;
                    account = deleted_account(&mut deleted_accounts) => {
                        stop.cancel();
                        control.await;
                        scheduled.await;
                        break Some(account);
                    }
                    withdrawal = withdrawal(&mut withdrawals, renewal) => {
                        // Unlike after a deletion, control isn't stopped first:
                        // a host that ignores the removal keeps its connection
                        // loop and its backoff exactly as they are.
                        let left = match withdrawal {
                            Withdrawal::SignedOut => true,
                            Withdrawal::Removed(credential, same_key) => {
                                let account = &credential.account_id;
                                let bearer = &credential.device_token;
                                match (same_key, &credential.replaced_by) {
                                    (Some(by), _) => self.host.device_copy_replaced(account, bearer, by).await,
                                    (None, Some(by)) => {
                                        self.host.device_replaced(account, bearer, by).await
                                    }
                                    (None, None) => self.host.device_removed(account, bearer).await,
                                }
                            }
                        };
                        if left {
                            signed_out = true;
                            stop.cancel();
                            control.await;
                            scheduled.await;
                            break None;
                        }
                    }
                    account = &mut control => {
                        stop.cancel();
                        scheduled.await;
                        break account;
                    }
                    () = &mut scheduled => {
                        stop.cancel();
                        break control.await;
                    }
                }
            };
            reactive_work.drain().await;
            if signed_out {
                continue;
            }
            let Some(account) = deleted_account else {
                return;
            };
            if !self
                .host
                .terminal(&account, TerminalReason::AccountDeleted)
                .await
            {
                return;
            }
        }
    }

    async fn reconnect(
        &self,
        renewal: &Renewal,
        relay_requests: &mut RelayControlReceiver,
        mut candidates: Option<&mut watch::Receiver<H::Candidates>>,
        renewal_enabled: &watch::Sender<bool>,
        reactive_work: &Arc<Work>,
    ) -> Option<String> {
        {
            let mut backoff = CONTROL_BACKOFF_INITIAL;
            let mut deterministic_refusal = ConsecutiveDeterministicRefusal::default();
            let mut proxy_faults = ProxyFaults::default();
            let mut reconnect_failures = fed_core::time::FailureLogThrottle::default();
            let mut enrollment_changes = self.credentials.enrollment_changes();
            let mut not_enrolled = false;
            loop {
                if self.shutdown.is_cancelled() {
                    return None;
                }
                if !(self.proxy_setting_known)() {
                    renewal_enabled.send_replace(false);
                    self.host.status(ControlStatus::ProxyNotProvided);
                    tokio::select! {
                        () = crate::internet::proxy_provided(self.proxy_setting_known) => {}
                        () = self.shutdown.cancelled() => return None,
                    }
                }
                // A write that races the credential read must wake the engine.
                if let Some(changes) = &mut enrollment_changes {
                    changes.borrow_and_update();
                }
                let credentials = Arc::clone(&self.credentials);
                let waiting = blocking_control_unit(move || credentials.waiting_for_approval())
                    .await
                    .and_then(std::convert::identity);
                let mut healthy_since = None;
                let mut credential_replaced = false;
                let mut rejected_bearer = None;
                let mut refused_bearer = None;
                let prepared = match waiting {
                    Ok(true) => {
                        not_enrolled = false;
                        renewal_enabled.send_replace(false);
                        self.host.status(ControlStatus::WaitingForApproval);
                        deterministic_refusal.reset();
                        proxy_faults = ProxyFaults::default();
                        // The timer is a fallback for writers outside this
                        // process. Rearming after each read cannot build a
                        // backlog of ticks while the credential store is slow.
                        tokio::select! {
                            () = enrollment_changed(enrollment_changes.as_mut()) => continue,
                            () = sleep(PENDING_APPROVAL_POLL_INTERVAL) => continue,
                            () = relay_requests.check.dial_requested() => continue,
                            () = self.shutdown.cancelled() => return None,
                        }
                    }
                    Ok(false) => self.prepare_session().await,
                    Err(error) => Err(error),
                };
                if matches!(prepared, Err(ControlError::NotEnrolled)) {
                    renewal_enabled.send_replace(false);
                    if !not_enrolled {
                        not_enrolled = true;
                        tracing::info!(target: "rdv-control", "not joined to an account yet; cloud discovery and relay stay off until this device joins one");
                        self.host.credential_error(false);
                        self.host.status(ControlStatus::NotEnrolled);
                    }
                    deterministic_refusal.reset();
                    proxy_faults = ProxyFaults::default();
                    backoff = CONTROL_BACKOFF_INITIAL;
                    if let Some(changes) = &mut enrollment_changes {
                        tokio::select! {
                            change = changes.changed() => if change.is_ok() { continue; },
                            () = self.shutdown.cancelled() => return None,
                        }
                    }
                    self.shutdown.cancelled().await;
                    return None;
                }
                not_enrolled = false;
                renewal_enabled.send_replace(true);
                let outcome = match prepared {
                    Ok((generation, credential)) => {
                        let result = self
                            .run_session_with_credential(
                                &credential,
                                generation,
                                relay_requests,
                                candidates.as_deref_mut(),
                                SessionProgress {
                                    healthy_since: &mut healthy_since,
                                    reconnect_failures: Some(&mut reconnect_failures),
                                    enrollment_changes: enrollment_changes.as_mut(),
                                    credential_replaced: &mut credential_replaced,
                                    reported_proxy_fault: proxy_faults.reported.is_some(),
                                },
                            )
                            .await;
                        if matches!(result, Err(ControlError::CredentialExpired)) {
                            rejected_bearer = Some(credential.device_token);
                        } else if matches!(
                            result,
                            Err(ControlError::Terminal(TerminalReason::AccountDeleted))
                        ) {
                            return decode_device_token_account_id(&credential.device_token).ok();
                        } else if result.as_ref().is_err_and(bearer_refused) {
                            refused_bearer = Some(credential.device_token);
                        }
                        result
                    }
                    Err(error) => Err(error),
                };
                if credential_replaced {
                    renewal_enabled.send_replace(false);
                    backoff = CONTROL_BACKOFF_INITIAL;
                    deterministic_refusal.reset();
                    proxy_faults = ProxyFaults::default();
                    continue;
                }
                backoff = backoff_after_session(
                    backoff,
                    outcome.is_ok(),
                    healthy_since.map_or(Duration::ZERO, |since| since.elapsed()),
                );
                let fault = match &outcome {
                    Err(error @ ControlError::Proxy(_)) => Some(cortexkit_tls::fault(error)),
                    _ => None,
                };
                let last_report = proxy_faults.reported;
                let report = proxy_faults.observe(fault);
                if let Some(fault) = report.filter(|fault| Some(*fault) != last_report) {
                    tracing::warn!(target: "rdv-control", proxy_code = fault.as_str(), "the network proxy blocked the connection to the CortexKit account service");
                }
                match outcome {
                    Ok(()) => {
                        deterministic_refusal.reset();
                        self.host.status(ControlStatus::Unreachable);
                    }
                    Err(ControlError::AccountKeyMismatch) => {
                        tracing::error!(target: "rdv-control",
                            "rendezvous account signing key mismatch; cloud state is locked out until interactive reset");
                        self.host.status(ControlStatus::AccountKeyMismatch);
                        // Only a new sign-in can end the lockout, and nothing
                        // connects before one is saved. The next session checks
                        // the service's key against the saved one again, so any
                        // other change of the enrollment ends here once more.
                        let Some(changes) = &mut enrollment_changes else {
                            return None;
                        };
                        renewal_enabled.send_replace(false);
                        tokio::select! {
                            change = changes.changed() => if change.is_err() { return None; },
                            () = self.shutdown.cancelled() => return None,
                        }
                        deterministic_refusal.reset();
                        proxy_faults = ProxyFaults::default();
                        backoff = CONTROL_BACKOFF_INITIAL;
                        continue;
                    }
                    Err(ControlError::CredentialExpired) => {
                        self.host.status(ControlStatus::Refused);
                        if !resume_after_rejection(
                            renewal,
                            &self.credentials,
                            self.shutdown,
                            rejected_bearer.as_deref(),
                            reactive_work,
                        )
                        .await
                        {
                            return None;
                        }
                    }
                    Err(error) => {
                        if matches!(error, ControlError::LocalCredential(_)) {
                            self.host.credential_error(true);
                        }
                        let refused = deterministic_refusal.observe(&error);
                        if let Some(repeated_failures) = fault
                            .is_none()
                            .then(|| reconnect_failures.failed(Instant::now()))
                            .flatten()
                        {
                            if refused {
                                tracing::error!(target: "rdv-control", repeated_failures, %error, "rendezvous control websocket refused");
                            } else {
                                tracing::warn!(target: "rdv-control", repeated_failures, %error, "rendezvous control websocket unavailable");
                            }
                        }
                        self.host.status(match error {
                            ControlError::NoCommonVersion(older) => {
                                ControlStatus::NoCommonVersion(older)
                            }
                            _ if refused => ControlStatus::Refused,
                            _ => {
                                report.map_or(ControlStatus::Unreachable, ControlStatus::ProxyFault)
                            }
                        });
                    }
                }
                if let Some(bearer) = &refused_bearer {
                    // The wait below still follows, so a refused attempt asks
                    // at most once and never dials sooner.
                    tokio::select! {
                        () = self.shutdown.cancelled() => return None,
                        () = check_refused_bearer(
                            renewal,
                            &self.credentials,
                            self.shutdown,
                            bearer,
                            reactive_work,
                        ) => {},
                    }
                }
                // Jitter spreads reconnects over 80–120% of the capped delay.
                let wait = backoff.mul_f64(1.0 + (rand::random::<f64>() - 0.5) * 0.4);
                backoff = (backoff * 2).min(CONTROL_BACKOFF_CAP);
                tokio::select! {
                    () = sleep(wait) => {},
                    () = relay_requests.check.dial_requested() => {
                        backoff = CONTROL_BACKOFF_INITIAL;
                    },
                    () = self.shutdown.cancelled() => return None,
                }
            }
        }
    }
}

async fn deleted_account(changes: &mut watch::Receiver<Option<String>>) -> String {
    while changes.changed().await.is_ok() {
        if let Some(account) = changes.borrow_and_update().clone() {
            return account;
        }
    }
    std::future::pending().await
}

async fn withdrawal(
    changes: &mut watch::Receiver<Option<Withdrawal>>,
    renewal: &Renewal,
) -> Withdrawal {
    while changes.changed().await.is_ok() {
        if let Some(withdrawal) = renewal.take_withdrawal() {
            return withdrawal;
        }
    }
    std::future::pending().await
}

async fn check_refused_bearer(
    renewal: &Renewal,
    credentials: &Arc<dyn ControlCredentials>,
    shutdown: &CancellationToken,
    refused: &str,
    work: &Arc<Work>,
) {
    // The host may have signed out or in since that attempt. Its new state
    // decides then, not this refusal.
    if current_token(credentials, shutdown, work).await.as_deref() == Some(refused) {
        renewal.check_after_refused_connection(refused, work).await;
    }
}

impl<H: ControlHooks> ControlClient<'_, H> {
    /// Connect and run one session without retrying or starting renewal.
    pub async fn run_once(
        &self,
        relay_requests: &mut RelayControlReceiver,
        candidate_updates: Option<&mut watch::Receiver<H::Candidates>>,
    ) -> Result<(), ControlError> {
        let mut enrollment_changes = self.credentials.enrollment_changes();
        let (generation, credential) = self.prepare_session().await?;
        self.run_session_with_credential(
            &credential,
            generation,
            relay_requests,
            candidate_updates,
            SessionProgress {
                healthy_since: &mut None,
                reconnect_failures: None,
                enrollment_changes: enrollment_changes.as_mut(),
                credential_replaced: &mut false,
                reported_proxy_fault: false,
            },
        )
        .await
    }

    async fn prepare_session(&self) -> Result<(u64, ControlCredential), ControlError> {
        let reconnect_generation = self.host.begin_reconnect();
        let credentials = Arc::clone(&self.credentials);
        let credential = blocking_control_unit(move || credentials.credential())
            .await
            .map_err(|error| ControlError::LocalCredential(error.to_string()))??;
        Ok((reconnect_generation, credential))
    }

    async fn run_session_with_credential(
        &self,
        credential: &ControlCredential,
        reconnect_generation: u64,
        relay_requests: &mut RelayControlReceiver,
        candidate_updates: Option<&mut watch::Receiver<H::Candidates>>,
        progress: SessionProgress<'_>,
    ) -> Result<(), ControlError> {
        // Dial even when the token's expiry is in the local past: the service
        // judges expiry, and a 401 or 4003 device_token_expired enters renewal.
        let claims = decode_device_token_claims(&credential.device_token)?;
        let local_pubkey = self.identity.public_key();
        if claims.x25519_pubkey_hex != local_pubkey.to_hex() {
            self.host.credential_error(true);
            return Err(ControlError::Protocol(
                "device token is bound to a different X25519 public key".to_string(),
            ));
        }
        self.host.credential_error(false);

        let mut request = self
            .config
            .control_url
            .as_str()
            .into_client_request()
            .map_err(|e| ControlError::Protocol(format!("bad rendezvous URL: {e}")))?;
        request.headers_mut().insert(
            AUTHORIZATION,
            format!("Bearer {}", credential.device_token)
                .parse()
                .map_err(|e| ControlError::Protocol(format!("bad Authorization header: {e}")))?,
        );
        request.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            RDV_SUBPROTOCOL.parse().map_err(|e| {
                ControlError::Protocol(format!("bad websocket protocol header: {e}"))
            })?,
        );
        if self.host.accepts_tombstone_self() {
            request.headers_mut().append(
                "ck-rendezvous-accept",
                tokio_tungstenite::tungstenite::http::HeaderValue::from_static("tombstone-self-v1"),
            );
        }
        if self.host.can_add_computers_by_code() {
            if let Some((name, value)) =
                crate::approvals::removal_other::AccountFeature::AddComputer.asked_for_by()
            {
                request.headers_mut().insert(
                    name,
                    tokio_tungstenite::tungstenite::http::HeaderValue::from_static(value),
                );
            }
        }
        if let Some(copy) = &self.device_copy {
            request
                .headers_mut()
                .insert(crate::device_copy::HEADER, copy.value());
        }

        let connect_deadline = Instant::now() + CONTROL_CONNECT_TIMEOUT;
        let mut same_key = None;
        let connected = tokio::time::timeout_at(
            connect_deadline,
            connect_websocket(request, None, connect_deadline),
        )
        .await
        .map_err(|_| ControlError::Protocol("connect timeout".to_string()))
        .and_then(|result| {
            result.map_err(|error| match error {
                WebSocketConnectError::Handshake(error) => {
                    if let tokio_tungstenite::tungstenite::Error::Http(response) = error.as_ref() {
                        if response.status().as_u16() == 401 {
                            same_key = response
                                .body()
                                .as_deref()
                                .and_then(|bytes| fed_core::strict_json::parse(bytes).ok())
                                .filter(|body| body["error"] == "device_removed")
                                .and_then(|body| {
                                    crate::device_copy::SameKeyReplacement::from_replaced_by(
                                        &body["replaced_by"],
                                    )
                                });
                        }
                    }
                    control_connect_error(*error)
                }
                WebSocketConnectError::Transport(error) if error.proxy().is_some() => {
                    ControlError::Proxy(error)
                }
                WebSocketConnectError::Transport(error) => {
                    ControlError::Protocol(format!("websocket connect: {error}"))
                }
            })
        });
        // The proxy is no longer the obstacle even if the account handshake
        // takes longer or ultimately fails for another reason.
        if progress.reported_proxy_fault && !matches!(connected, Err(ControlError::Proxy(_))) {
            self.host.status(ControlStatus::Unreachable);
        }
        if let Some(by) = same_key {
            *progress.credential_replaced = self
                .host
                .device_copy_replaced(&claims.account_id, &credential.device_token, by)
                .await;
        }
        let (mut ws, response) = connected?;
        if !negotiated_rdv_subprotocol(response.headers().get(SEC_WEBSOCKET_PROTOCOL)) {
            return Err(ControlError::Protocol(
                "rendezvous server did not negotiate rdv-v1".to_string(),
            ));
        }
        self.host.adding_computers_by_code(
            &claims.account_id,
            crate::approvals::removal_other::AccountFeature::AddComputer
                .named_in(response.headers()),
        );

        let challenge = tokio::time::timeout(CONTROL_CHALLENGE_TIMEOUT, async {
            loop {
                let first = ws
                    .next()
                    .await
                    .ok_or_else(|| {
                        ControlError::Protocol("websocket closed before hello challenge".into())
                    })?
                    .map_err(|e| ControlError::Protocol(format!("websocket read: {e}")))?;
                match first {
                    Message::Ping(_) | Message::Pong(_) => continue,
                    first => {
                        let bytes = message_bytes(first)?;
                        return match parse_server_message(&bytes).map_err(ControlError::Message)? {
                            ServerMessage::HelloChallenge(challenge) => Ok(ChallengeBody {
                                challenge_id: challenge.challenge_id,
                                nonce: challenge.nonce,
                                server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey,
                                expires_at_ms: challenge.expires_at_ms,
                            }),
                            other => Err(ControlError::Protocol(format!(
                                "expected hello_challenge, got {other:?}"
                            ))),
                        };
                    }
                }
            }
        })
        .await
        .map_err(|_| ControlError::Protocol("hello challenge timeout".to_string()))??;

        run_monitored_control_session(
            &mut ws,
            self,
            credential,
            &claims,
            challenge,
            reconnect_generation,
            relay_requests,
            candidate_updates,
            progress,
        )
        .await
    }
}

/// The backoff to wait with after a control session ends.
///
/// Only a session that stayed connected for at least `CONTROL_HEALTHY_SESSION`
/// resets it, even on clean EOF: accepting and closing immediately is still a
/// failure loop. Without a healthy-session reset, a connection lost after
/// hours of healthy service waited as long as the last failure streak left
/// the backoff, and on a long-running daemon that ratchets to the 60s cap and
/// stays there, keeping this computer out of the directory (and unreachable by
/// relay) for about a minute after every network blip.
pub fn backoff_after_session(current: Duration, _ended_ok: bool, lasted: Duration) -> Duration {
    if lasted >= CONTROL_HEALTHY_SESSION {
        CONTROL_BACKOFF_INITIAL
    } else {
        current
    }
}

#[cfg(feature = "test-probes")]
pub async fn resume_after_credential_expired(
    renewal: &Renewal,
    credentials: &Arc<dyn ControlCredentials>,
    shutdown: &tokio_util::sync::CancellationToken,
) -> bool {
    let work = Arc::new(Work::default());
    let rejected = current_token(credentials, shutdown, &work).await;
    let resume =
        resume_after_rejection(renewal, credentials, shutdown, rejected.as_deref(), &work).await;
    work.drain().await;
    resume
}

async fn resume_after_rejection(
    renewal: &Renewal,
    credentials: &Arc<dyn ControlCredentials>,
    shutdown: &tokio_util::sync::CancellationToken,
    rejected: Option<&str>,
    work: &Arc<Work>,
) -> bool {
    if shutdown.is_cancelled() {
        return false;
    }
    loop {
        if current_token(credentials, shutdown, work)
            .await
            .is_some_and(|token| {
                Some(token.as_str()) != rejected && decode_device_token_claims(&token).is_ok()
            })
        {
            return true;
        }
        let outcome = tokio::select! {
            biased;
            () = shutdown.cancelled() => return false,
            outcome = renewal.check_after_rejection(rejected, work) => outcome,
        };
        let deadline = match outcome {
            CheckOutcome::Usable => return true,
            CheckOutcome::RetryAt(deadline) => {
                deadline.min(Instant::now() + REJECTED_TOKEN_POLL_INTERVAL)
            }
            CheckOutcome::Terminal | CheckOutcome::Provider(_) => {
                // Local expiry is diagnostic, not authorization. A daemon-owned replacement
                // credential still has to authenticate with the service.
                Instant::now() + REJECTED_TOKEN_POLL_INTERVAL
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => return false,
            () = sleep_until(deadline) => {},
        }
    }
}

async fn current_token(
    credentials: &Arc<dyn ControlCredentials>,
    shutdown: &CancellationToken,
    work: &Arc<Work>,
) -> Option<String> {
    let credentials = Arc::clone(credentials);
    tokio::select! {
        biased;
        () = shutdown.cancelled() => None,
        result = work.blocking(move || credentials.current_token()) => result.ok()?.ok(),
    }
}

/// rdv-wire.md requires the upgrade to select exactly one subprotocol the
/// client offered. This client offers only `rdv-v1`, so any other answer,
/// including a list that merely contains it, is a server speaking something
/// else.
pub fn negotiated_rdv_subprotocol(
    header: Option<&tokio_tungstenite::tungstenite::http::HeaderValue>,
) -> bool {
    header.is_some_and(|value| value.as_bytes() == RDV_SUBPROTOCOL.as_bytes())
}

pub struct ControlSocketLiveness {
    last_ping_at: Instant,
    last_pong_at: Instant,
    last_answer: LastHeard,
    /// The ping of a check an app asked for: its payload, which only the pong
    /// to this ping carries, and when the answer is late.
    check: Option<([u8; 16], Instant)>,
}

impl Default for ControlSocketLiveness {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlSocketLiveness {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemSleepClock))
    }

    fn with_clock(clock: Arc<dyn SleepClock>) -> Self {
        let now = Instant::now();
        Self {
            last_ping_at: now,
            last_pong_at: now,
            last_answer: LastHeard::new(clock),
            check: None,
        }
    }

    fn record_pong(&mut self, payload: &[u8]) {
        self.last_pong_at = Instant::now();
        // An older pong may have waited in the socket while the device slept.
        self.check.take_if(|(asked, _)| asked.as_slice() == payload);
    }

    /// The ping that starts a check, or an error if the connection has been
    /// silent for too long to bother.
    fn start_check(&mut self) -> Result<Message, ControlError> {
        if self.last_answer.age() > ANSWER_STALENESS {
            return Err(ControlError::ControlPongStale);
        }
        let payload = rand::random::<[u8; 16]>();
        self.check = Some((payload, Instant::now() + CHECK_WAIT));
        Ok(Message::Ping(payload.to_vec().into()))
    }

    // Returns whether this scheduler tick must send a Ping. A Pong only updates
    // `last_pong_at`; it is never awaited, so a swallowed response cannot stall
    // the session loop.
    fn ping_due(&mut self) -> Result<bool, ControlError> {
        let now = Instant::now();
        if self.last_pong_at < self.last_ping_at
            && now.duration_since(self.last_ping_at) >= CONTROL_PONG_STALENESS
        {
            return Err(ControlError::ControlPongStale);
        }
        if now.duration_since(self.last_ping_at) >= CONTROL_PING_INTERVAL {
            self.last_ping_at = now;
            return Ok(true);
        }
        Ok(false)
    }
}

struct SessionProgress<'a> {
    healthy_since: &'a mut Option<Instant>,
    reconnect_failures: Option<&'a mut fed_core::time::FailureLogThrottle>,
    enrollment_changes: Option<&'a mut watch::Receiver<()>>,
    credential_replaced: &'a mut bool,
    reported_proxy_fault: bool,
}

impl SessionProgress<'_> {
    fn needs_credential_refresh(&self) -> bool {
        self.enrollment_changes
            .as_ref()
            .is_some_and(|changes| changes.has_changed().unwrap_or(false))
    }

    async fn refresh_credential<H: ControlHooks>(
        &mut self,
        client: &ControlClient<'_, H>,
        credential: &ControlCredential,
        claims: &DeviceTokenClaims,
    ) -> Result<bool, ControlError> {
        if let Some(changes) = self.enrollment_changes.as_deref_mut() {
            changes.borrow_and_update();
        }
        let credentials = Arc::clone(&client.credentials);
        *self.credential_replaced = blocking_control_unit({
            let pin = credential.account_signing_key.clone();
            let binding = (
                claims.account_id.clone(),
                claims.x25519_pubkey_hex.clone(),
                claims.token_id.clone(),
                claims.token_version.clone(),
            );
            move || {
                if credentials.waiting_for_approval()? {
                    return Ok(true);
                }
                let updated = match credentials.credential() {
                    Ok(updated) => updated,
                    Err(ControlError::NotEnrolled) => return Ok(true),
                    Err(error) => return Err(error),
                };
                let claims = decode_device_token_claims(&updated.device_token)?;
                Ok(updated.account_signing_key != pin
                    || (
                        claims.account_id,
                        claims.x25519_pubkey_hex,
                        claims.token_id,
                        claims.token_version,
                    ) != binding)
            }
        })
        .await??
            || client.host.needs_account_reconnect();
        Ok(*self.credential_replaced)
    }
}

async fn enrollment_changed(changes: Option<&mut watch::Receiver<()>>) {
    if let Some(changes) = changes {
        if changes.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

#[cfg(feature = "test-probes")]
#[allow(clippy::too_many_arguments)]
pub async fn run_authenticated_control_session<W, E, H: ControlHooks>(
    ws: &mut W,
    client: &ControlClient<'_, H>,
    credential: &ControlCredential,
    claims: &DeviceTokenClaims,
    challenge: ChallengeBody,
    reconnect_generation: u64,
    relay_requests: &mut RelayControlReceiver,
    candidate_updates: Option<&mut watch::Receiver<H::Candidates>>,
    healthy_since: &mut Option<Instant>,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Stream<Item = Result<Message, E>> + Unpin,
    W::Error: fmt::Display,
    E: fmt::Display,
{
    run_monitored_control_session(
        ws,
        client,
        credential,
        claims,
        challenge,
        reconnect_generation,
        relay_requests,
        candidate_updates,
        SessionProgress {
            healthy_since,
            reconnect_failures: None,
            enrollment_changes: None,
            credential_replaced: &mut false,
            reported_proxy_fault: false,
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_monitored_control_session<W, E, H: ControlHooks>(
    ws: &mut W,
    client: &ControlClient<'_, H>,
    credential: &ControlCredential,
    claims: &DeviceTokenClaims,
    challenge: ChallengeBody,
    reconnect_generation: u64,
    relay_requests: &mut RelayControlReceiver,
    mut candidate_updates: Option<&mut watch::Receiver<H::Candidates>>,
    mut progress: SessionProgress<'_>,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Stream<Item = Result<Message, E>> + Unpin,
    W::Error: fmt::Display,
    E: fmt::Display,
{
    *progress.healthy_since = None;
    let gate = Arc::clone(&relay_requests.check);
    let result = async {
        if progress.needs_credential_refresh() && progress.refresh_credential(client, credential, claims).await? {
            return Ok(());
        }
        let local_pubkey = client.identity.public_key();
        let mut state = SessionState::new();
        state.peers = Arc::clone(&gate.peers);
        let mut ack_outbox_changes = client.host.ack_outbox_changes();
        let context = HelloPopContext::new(
            client.identity,
            claims.account_id.clone(),
            claims.token_id.clone(),
            claims.token_version.clone(),
            &challenge,
        );
        let proof = prove_hello_context(client.identity, client.signer, &context)
            .map_err(ControlError::Message)?;
        let hello = ClientMessage::Hello(Hello {
            seq: state.next_seq()?,
            challenge_id: challenge.challenge_id,
            ed25519_sig_hex: proof.ed25519_sig_hex,
            x25519_proof_hex: proof.x25519_proof_hex,
        });
        send_client_message(ws, &hello).await?;
        let advertised = if let Some(updates) = candidate_updates.as_deref_mut() {
            let initial_candidates = updates.borrow_and_update().clone();
            send_candidate_update(ws, &mut state, &initial_candidates).await?
        } else { 0 };
        let mut next_candidate_keepalive = Instant::now() + CANDIDATE_KEEPALIVE_INTERVAL;
        // The reconnect-generation guard is installed before handshaking. Its roster
        // resync mark must be durable before the loop accepts freshness or reports Connected.
        client.host.commit_reconnect(reconnect_generation).await?;
        client.host.status(ControlStatus::Connected);
        let barrier_deadline = Instant::now() + CONTROL_BARRIER_TIMEOUT;
        // The count is what this node SENT, returned by send_candidate_update.
        // `state.local_candidates` is NOT that: it is the service's mirror of us,
        // assigned only from the registry row matching our own key, which arrives
        // later in the message loop. Reading it here printed 0 unconditionally on
        // every connect regardless of what was advertised — a mislabelled read that
        // agreed with a real defect while being unable to observe it.
        tracing::info!(target: "rdv-control", candidate_count = advertised,
            account = %claims.account_id, "rendezvous control websocket connected");

        let mut pending_relay = PendingRelayGrants::new();
        // Applying the first registry snapshot drains the outbox immediately.
        // Later scans catch writes from other processes, such as the CLI.
        let mut ack_outbox_poll = tokio::time::interval_at(
            Instant::now() + ACK_OUTBOX_POLL_INTERVAL,
            ACK_OUTBOX_POLL_INTERVAL,
        );
        ack_outbox_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut heartbeat_tick = tokio::time::interval(CONTROL_PONG_STALENESS);
        heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The first probe is due after the full ping interval, not immediately
        // after authentication.
        heartbeat_tick.tick().await;
        let mut liveness = ControlSocketLiveness::with_clock(Arc::clone(&gate.clock));
        gate.connected();
        let mut candidate_retry = tokio::time::interval(Duration::from_secs(1));
        candidate_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The advertiser closes its channel only by dying. Reconnecting cannot
        // revive it, and ending the session would also stop tombstones and
        // signaling, so the session keeps running and goes on republishing the
        // last advertisement it received.
        let serving = candidate_updates.is_some();
        let mut candidate_producer_open = serving;
        enum CandidateLoopLog {
            AdvertiserStopped,
            LocalAddressChange(usize),
            Keepalive(usize),
        }
        let mut checking = false;
        loop {
            // The cursor is seeded by the first signed snapshot. Only start
            // healthy time once its handler has completed successfully.
            if state.server_cursor.expected_next.is_some() && progress.healthy_since.is_none() {
                *progress.healthy_since = Some(Instant::now());
                if let Some(unreported_failures) = progress.reconnect_failures.as_deref_mut()
                    .and_then(fed_core::time::FailureLogThrottle::recovered) {
                    tracing::info!(target: "rdv-control", unreported_failures, "rendezvous control websocket recovered");
                }
            }
            if progress.needs_credential_refresh() && progress.refresh_credential(client, credential, claims).await? {
                return Ok(());
            }
            if checking && liveness.check.is_none() {
                checking = false;
                gate.kept();
            }
            let check_deadline = liveness.check.map(|(_, deadline)| deadline);
            let relay_deadline = pending_relay.by_seq.values().map(|(_, _, deadline)| *deadline).min();
            let mut candidate_log = None;
            tokio::select! {
                () = client.shutdown.cancelled() => return Ok(()),
                () = gate.wanted(), if !checking => {
                    checking = true;
                    let ping = liveness.start_check()?;
                    tokio::time::timeout(CHECK_WAIT, write_control_message(ws, ping))
                        .await
                        .map_err(|_| ControlError::ControlPongStale)??;
                }
                () = sleep_until(check_deadline.unwrap_or_else(Instant::now)), if check_deadline.is_some() => {
                    return Err(ControlError::ControlPongStale);
                }
                () = sleep_until(barrier_deadline), if state.server_cursor.expected_next.is_none() => {
                    return Err(ControlError::Protocol("registry snapshot timeout".into()));
                }
                _ = candidate_retry.tick(), if !state.pending_candidates.is_empty() => {
                    retry_pending_candidates(ws, client.host, &mut state).await?;
                }
                changed = async { candidate_updates.as_deref_mut().expect("candidate producer present").changed().await }, if candidate_producer_open => {
                    if changed.is_err() {
                        candidate_producer_open = false;
                        candidate_log = Some(CandidateLoopLog::AdvertiserStopped);
                    } else {
                        let candidates = candidate_updates.as_deref_mut().expect("candidate producer present").borrow_and_update().clone();
                        let advertised = send_candidate_update(ws, &mut state, &candidates).await?;
                        next_candidate_keepalive = Instant::now() + CANDIDATE_KEEPALIVE_INTERVAL;
                        candidate_log = Some(CandidateLoopLog::LocalAddressChange(advertised));
                    }
                }
                // Re-send the last settled advertisement so a stable address set
                // cannot expire out of discovery while this socket stays up, and
                // sooner when the service asked for a retry after a transient
                // refusal.
                _ = sleep_until(
                    state
                        .candidate_republish_at
                        .map_or(next_candidate_keepalive, |at| at.min(next_candidate_keepalive)),
                ) , if serving => {
                    let candidates = candidate_updates.as_deref().expect("candidate producer present").borrow().clone();
                    let advertised = send_candidate_update(ws, &mut state, &candidates).await?;
                    next_candidate_keepalive = Instant::now() + CANDIDATE_KEEPALIVE_INTERVAL;
                    candidate_log = Some(CandidateLoopLog::Keepalive(advertised));
                }
                _ = ack_outbox_poll.tick(), if state.server_cursor.expected_next.is_some() => {
                    drain_ack_outbox(ws, client.host, &mut state).await?;
                }
                changed = async { ack_outbox_changes.as_mut().expect("outbox change receiver").changed().await },
                    if state.server_cursor.expected_next.is_some() && ack_outbox_changes.is_some() => {
                    if changed.is_ok() {
                        drain_ack_outbox(ws, client.host, &mut state).await?;
                    } else {
                        ack_outbox_changes = None;
                    }
                }
                () = sleep_until(state.ack_outbox_retry_at.unwrap_or_else(Instant::now)),
                    if state.ack_outbox_retry_at.is_some() => {
                    drain_ack_outbox(ws, client.host, &mut state).await?;
                }
                () = sleep_until(relay_deadline.unwrap_or_else(Instant::now)), if relay_deadline.is_some() => {
                    pending_relay.prune_expired();
                }
                _ = sleep_until(state.earliest_requested_deadline().unwrap_or_else(Instant::now)),
                    if state.earliest_requested_deadline().is_some() => {
                    state.expire_requested_into_retries(local_pubkey);
                }
                _ = sleep_until(state.retry_not_before.unwrap_or_else(Instant::now)),
                    if state.retry_not_before.is_some() && !state.connect_retries.is_empty() => {
                    state.set_unpaired_retries_aside(|peer| client.host.asks_for_candidates(peer));
                    send_next_connect_retry(ws, local_pubkey, &mut state).await?;
                }
                _ = heartbeat_tick.tick() => {
                    state.ask_newly_paired(|peer| client.host.asks_for_candidates(peer));
                    // Read only already-buffered frames, with a fixed budget so
                    // continuous input cannot starve heartbeat adjudication.
                    for _ in 0..32 {
                        if progress.needs_credential_refresh() {
                            break;
                        }
                        let Some(message) = ws.next().now_or_never() else { break; };
                        let context = ControlSessionContext { client, credential, claims, serving };
                        if !process_control_message(ws, context, &mut state, &mut pending_relay, &mut liveness, message).await? {
                            return Ok(());
                        }
                    }
                    if liveness.ping_due()? {
                        write_control_message(ws, Message::Ping(Vec::new().into())).await?;
                    }
                }
                incoming = async {
                    // A change already signaled when a frame is ready must be
                    // checked before applying that frame under the old pin.
                    tokio::select! {
                        biased;
                        () = enrollment_changed(progress.enrollment_changes.as_deref_mut()) => None,
                        message = ws.next() => Some(message),
                    }
                } => {
                    let Some(message) = incoming else {
                        if progress.refresh_credential(client, credential, claims).await? {
                            return Ok(());
                        }
                        continue;
                    };
                    let context = ControlSessionContext { client, credential, claims, serving };
                    if !process_control_message(ws, context, &mut state, &mut pending_relay, &mut liveness, message).await? {
                        break;
                    }
                }
                queued = relay_requests.recv_request() => {
                    let Some(queued) = queued else { return Err(ControlError::Protocol("relay request producer closed".into())); };
                    let request = queued.request;
                    if !request.response.is_closed() {
                        if !lower_pubkey_initiates(local_pubkey, request.peer) {
                            let _ = request.response.send(Err(RelayControlError::AdmissionRefused));
                            continue;
                        }
                        if let Some(admission) = queued.admission {
                            if !admission.await {
                                let _ = request.response.send(Err(RelayControlError::AdmissionRefused));
                                continue;
                            }
                        }
                        if let Err(error) = client.host.before_relay_open(request.peer).await {
                            let _ = request.response.send(Err(error));
                            continue;
                        }
                        send_relay_open(ws, &mut state, &mut pending_relay, request).await?;
                    }
                }
            }
            match candidate_log {
                Some(CandidateLoopLog::AdvertiserStopped) => {
                    tracing::error!(target: "rdv-control",
                        "local candidate advertiser stopped; keeping the last advertisement until the app restarts"
                    );
                    client.host.candidate_producer_closed();
                    continue;
                }
                Some(CandidateLoopLog::LocalAddressChange(advertised)) => {
                    tracing::info!(target: "rdv-control", candidate_count = advertised,
                        "local address change detected; re-advertised the local candidates"
                    );
                }
                Some(CandidateLoopLog::Keepalive(advertised)) => {
                    tracing::debug!(target: "rdv-control", candidate_count = advertised,
                        "candidate advertisement keepalive; re-advertised the local candidates"
                    );
                }
                None => {}
            }
        }
        Ok(())
    }
    .await;

    // Once the authenticated loop has ended, the socket cannot carry authority
    // updates. Clear Connected before the caller enters reconnect backoff.
    client.host.status(ControlStatus::Unreachable);
    gate.disconnected();
    result
}

pub async fn process_control_message<W, E, H: ControlHooks>(
    ws: &mut W,
    context: ControlSessionContext<'_, '_, H>,
    state: &mut SessionState,
    pending_relay: &mut PendingRelayGrants,
    liveness: &mut ControlSocketLiveness,
    message: Option<Result<Message, E>>,
) -> Result<bool, ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
    E: fmt::Display,
{
    let Some(message) = message else {
        return Ok(false);
    };
    let message = message.map_err(|e| ControlError::Protocol(format!("websocket read: {e}")))?;
    liveness.last_answer.touch();
    if let Message::Close(Some(frame)) = &message {
        if frame.code == CloseCode::from(4008) {
            tracing::warn!(target: "rdv-control",
                "rendezvous control closed with 4008; retaining ACK outbox rows and reconnecting with backoff"
            );
            return Err(ControlError::Protocol(
                "rendezvous control closed with 4008".into(),
            ));
        }
        if frame.code == CloseCode::from(4002) {
            // A short superseded session must retain its failure backoff.
            // Log the device-key collision separately from network failures.
            //
            // Logged specifically because the generic text is
            // "websocket closed", which reads as a network fault. The
            // rendezvous service evicts on 4002 only when another connection
            // completes hello with THIS device key, so the cause is
            // always a second holder of the key, never the network.
            tracing::warn!(target: "rdv-control",
                "rendezvous evicted this control session (4002 superseded): another \
                 connection authenticated with this device key. Two clients sharing one \
                 enrolled key will evict each other indefinitely. Reconnecting with backoff."
            );
            context.client.host.superseded();
        }
    }
    let bytes = match message {
        Message::Ping(_) => return Ok(true),
        Message::Pong(payload) => {
            liveness.record_pong(&payload);
            return Ok(true);
        }
        message => message_bytes(message)?,
    };
    let server = match parse_server_message(&bytes) {
        Ok(server) => server,
        // The service answers a text `ping` with a text `pong` at the
        // WebSocket layer, outside its dispatcher, so the reply carries no
        // server_seq and can arrive at any moment, even before the barrier.
        // It is not a control message: it never reaches the cursor.
        Err(_) if is_unsequenced_pong(&bytes) => return Ok(true),
        Err(error) => return Err(ControlError::Message(error)),
    };
    handle_server_message(ws, context, state, pending_relay, server, &bytes).await?;
    Ok(true)
}

pub struct ControlSessionContext<'a, 'config, H> {
    pub client: &'a ControlClient<'config, H>,
    pub credential: &'a ControlCredential,
    pub claims: &'a DeviceTokenClaims,
    pub serving: bool,
}

impl<H: ControlHooks> ControlSessionContext<'_, '_, H> {
    fn local_key(&self) -> PublicKey {
        self.client.identity.public_key()
    }
}

pub async fn handle_server_message<W, H: ControlHooks>(
    ws: &mut W,
    context: ControlSessionContext<'_, '_, H>,
    state: &mut SessionState,
    pending_relay: &mut PendingRelayGrants,
    server: ServerMessage,
    bytes: &[u8],
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    match server {
        ServerMessage::Signed(raw) => {
            let Some(authenticated) = authenticate_signed_payload(
                &context.credential.account_signing_key,
                state,
                raw,
                bytes,
                context.client.host.accepts_tombstone_self(),
                parse_control_signed_payload,
            )?
            else {
                return Ok(());
            };
            let AuthenticatedSignedPayload {
                payload,
                dropped_registry_rows,
                is_snapshot,
                removal_self,
            } = authenticated;
            log_dropped_registry_rows(&dropped_registry_rows, context.local_key());
            state.dropped_snapshot_peers = dropped_registry_rows
                .iter()
                .filter_map(|row| PublicKey::from_hex(&row.x25519_pubkey_hex).ok())
                .collect();
            // The credential and claims are fixed for the whole session, so the
            // binding is hashed once, on the first authenticated frame.
            if state.qr_binding.is_none() {
                state.qr_binding = Some(registry::qr_binding_for_account(
                    context.credential,
                    &context.claims.account_id,
                ));
            }
            let local_pubkey = context.local_key();
            let self_row_capabilities = match &payload {
                SignedPayload::RegistrySnapshot(snapshot) => {
                    registry_self_row_capabilities(&snapshot.devices, local_pubkey)
                }
                _ => None,
            };
            handle_signed_payload(
                ws,
                context.client.host,
                local_pubkey,
                context.serving,
                state,
                payload,
                removal_self,
            )
            .await?;
            if let Some(capabilities) = self_row_capabilities {
                if context.serving {
                    // The signed row shows the service's current capabilities,
                    // which may differ from what the host requested.
                    tracing::info!(target: "rdv-control", ?capabilities,
                        "rendezvous lists this device's capabilities"
                    );
                }
                if !state.capability_update_checked {
                    state.capability_update_checked = true;
                    if context.serving {
                        context.client.host.self_capabilities(
                            &capabilities,
                            context.client.config,
                            &context.credential.device_token,
                            context.client.shutdown,
                        );
                    }
                    let host = context.client.host;
                    let wanted = [
                        (host.account_deletion_notices(), ACCOUNT_DELETION_CAPABILITY),
                        (host.device_approval_notices(), DEVICE_APPROVAL_CAPABILITY),
                    ];
                    advertise_notices(
                        &context,
                        capabilities,
                        wanted
                            .into_iter()
                            .filter(|(on, _)| *on)
                            .map(|(_, token)| token),
                    );
                }
            }
            if is_snapshot {
                drain_ack_outbox(ws, context.client.host, state).await?;
            }
        }
        ServerMessage::Refusal(refusal) => {
            match state.observe_server_frame(
                Some(decimal_u64(
                    "refusal server_seq",
                    refusal.server_seq.as_str(),
                )?),
                false,
                bytes,
            ) {
                CursorAction::Process => {}
                CursorAction::Drop => return Ok(()),
                CursorAction::Close => return Err(ControlError::SequenceViolation),
            }
            if pending_relay.refusal(&refusal) {
                // Relay-open refusals retain their existing one-shot completion path.
            } else if refusal.of_type == "connect_request" {
                let of_seq = match decimal_u64("refusal of_seq", refusal.of_seq.as_str()) {
                    Ok(of_seq) => of_seq,
                    Err(error) => {
                        tracing::warn!(target: "rdv-control", %error,
                            "rendezvous returned an invalid connect_request refusal sequence"
                        );
                        return Ok(());
                    }
                };
                let Some(peer) = state.clear_requested_seq(of_seq) else {
                    tracing::debug!(target: "rdv-control", of_seq = of_seq, "ignoring stale connect_request refusal for a cleared sequence");
                    return Ok(());
                };
                if refusal.code == "rate_limited" {
                    let retry_after = refusal
                        .retry_after_ms
                        .as_ref()
                        .and_then(|value| value.parse_u64().ok())
                        .map(Duration::from_millis)
                        .unwrap_or(CONNECT_RETRY_PACE)
                        .max(CONNECT_RETRY_PACE);
                    let now = Instant::now();
                    let due = now
                        .checked_add(retry_after)
                        .or_else(|| now.checked_add(CONNECT_RETRY_PACE))
                        .unwrap_or(now);
                    state.enqueue_connect_retry(peer, due, false);
                } else {
                    tracing::warn!(target: "rdv-control",
                        code = refusal.code.as_str(), of_seq = refusal.of_seq.as_str(),
                        detail = %refusal.message, "the rendezvous refused a connect_request"
                    );
                }
            } else if refusal.of_type == "candidate_update" {
                if !candidate_update_refusal_is_transient(&refusal.code) {
                    // `bad_request` (rdv-wire.md section 8.1): the same
                    // advertisement would be refused again, so the session
                    // restarts, and repeated refusals mark the rendezvous
                    // health state `refused`.
                    return Err(ControlError::CandidateUpdateRefused(format!(
                        "{}: {}",
                        refusal.code, refusal.message
                    )));
                }
                let retry_after = refusal
                    .retry_after_ms
                    .as_ref()
                    .and_then(|value| value.parse_u64().ok())
                    .map(Duration::from_millis)
                    .unwrap_or(CANDIDATE_UPDATE_RETRY_DEFAULT)
                    .max(CANDIDATE_UPDATE_RETRY_FLOOR);
                tracing::warn!(target: "rdv-control",
                    code = refusal.code.as_str(), of_seq = refusal.of_seq.as_str(),
                    retry_after_ms = retry_after.as_millis(), detail = %refusal.message,
                    "the rendezvous refused a candidate_update; will resend"
                );
                let now = Instant::now();
                state.candidate_republish_at = Some(now.checked_add(retry_after).unwrap_or(now));
            } else {
                tracing::warn!(target: "rdv-control",
                    kind = refusal.of_type.as_str(), code = refusal.code.as_str(),
                    of_seq = refusal.of_seq.as_str(), detail = %refusal.message,
                    "the rendezvous refused a control message"
                );
            }
        }
        ServerMessage::RelayGrant(grant) => {
            match state.observe_server_frame(
                Some(decimal_u64(
                    "relay_grant server_seq",
                    grant.server_seq.as_str(),
                )?),
                false,
                bytes,
            ) {
                CursorAction::Process => {}
                CursorAction::Drop => return Ok(()),
                CursorAction::Close => return Err(ControlError::SequenceViolation),
            }
            let of_seq = grant.of_seq.clone();
            let ticket = RelayGrantTicket::received_now(
                context.claims.account_id.clone(),
                context.client.config.relay_base_url.clone(),
                context.client.config.allow_insecure_relay,
                grant,
            );
            let host = context.client.host;
            let unsolicited =
                route_relay_grant_with(pending_relay, ticket, of_seq.as_deref(), |ticket| {
                    host.capture_relay_attempt(ticket)
                })
                .await?;
            if let Some(ticket) = unsolicited {
                host.unsolicited_grant(ticket).await;
            }
        }
        ServerMessage::RelayChallenge(_) | ServerMessage::RelayReady(_) => {
            return Err(ControlError::Protocol(
                "relay messages are only valid on the relay data websocket".to_string(),
            ));
        }
        ServerMessage::HelloChallenge(_) => {
            return Err(ControlError::Protocol(
                "unexpected hello_challenge after hello".to_string(),
            ));
        }
    }
    Ok(())
}

/// Adds the missing notice capabilities in one request, because each request replaces the
/// whole list.
fn advertise_notices<H: ControlHooks>(
    context: &ControlSessionContext<'_, '_, H>,
    mut capabilities: Vec<String>,
    wanted: impl Iterator<Item = &'static str>,
) {
    let mut added = Vec::new();
    for token in wanted {
        // The signed row has already passed registry validation, including sort order.
        let Err(position) = capabilities.binary_search_by(|known| known.as_str().cmp(token)) else {
            continue;
        };
        if capabilities.len() == MAX_REGISTRY_CAPABILITIES {
            tracing::warn!(target: "rdv-control", capability = %token,
                "cannot advertise a capability because adding it would exceed the rendezvous capability limit"
            );
            continue;
        }
        capabilities.insert(position, token.to_owned());
        added.push(token);
    }
    if added.is_empty() {
        return;
    }
    let added = added.join(" and ");

    let config = context.client.config.clone();
    let device_token = context.credential.device_token.clone();
    let shutdown = context.client.shutdown.clone();
    // The bounded HTTP request is independent of the control socket and must
    // not keep operating with the device bearer after shutdown.
    tokio::spawn(async move {
        let mut advertise_error = None;
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {}
            result = update_device_capabilities(&config, &device_token, &capabilities) => {
                advertise_error = result.err();
            }
        }
        if let Some(error) = advertise_error {
            tracing::warn!(target: "rdv-control", detail = %added, %error,
                "could not advertise capabilities to the rendezvous; will retry on the next control connection"
            );
        }
    });
}

pub fn registry_self_row_capabilities(
    rows: &[RegistryRow],
    local_pubkey: PublicKey,
) -> Option<Vec<String>> {
    rows.iter().find_map(|row| {
        (PublicKey::from_hex(&row.x25519_pubkey_hex).ok() == Some(local_pubkey))
            .then(|| row.capabilities.clone())
    })
}

pub async fn handle_signed_payload<W, H: ControlHooks>(
    ws: &mut W,
    host: &H,
    local_key: PublicKey,
    serving: bool,
    state: &mut SessionState,
    payload: SignedPayload,
    removal_self: Option<bool>,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    match payload {
        SignedPayload::ComputerAdded(ref added) => {
            let notice_id = added.notice_id.clone();
            if host.notice(state.qr_binding.as_deref(), payload).await? {
                send_client_message(
                    ws,
                    &ClientMessage::ComputerAddedAck(fed_core::rdv::ComputerAddedAck {
                        seq: state.next_seq()?,
                        notice_id,
                    }),
                )
                .await?;
            }
        }
        notice @ (SignedPayload::DeviceApprovalPending(_)
        | SignedPayload::DeviceApprovalResolved(_)
        | SignedPayload::DeviceRemovalPending(_)
        | SignedPayload::DeviceRemovalResolved(_)
        | SignedPayload::DeviceMergePending(_)
        | SignedPayload::DeviceMergeResolved(_)
        | SignedPayload::AccountDeletionPending(_)
        | SignedPayload::AccountDeletionResolved(_)) => {
            if matches!(
                notice,
                SignedPayload::AccountDeletionPending(_)
                    | SignedPayload::AccountDeletionResolved(_)
            ) && !host.account_deletion_notices()
            {
                return Err(ControlError::Protocol(
                    "account deletion notice without local capability".into(),
                ));
            }
            let binding = state.qr_binding.clone();
            write_notice_ack(ws, state, notice, |notice| async move {
                host.notice(binding.as_deref(), notice).await
            })
            .await?;
        }
        SignedPayload::RegistrySnapshot(snapshot) => {
            let server_seq =
                decimal_u64("registry_snapshot server_seq", snapshot.server_seq.as_str())?;
            let retained = std::mem::take(&mut state.dropped_snapshot_peers);
            let kept = retained.clone();
            host.apply_registry(
                state.qr_binding.as_deref(),
                local_key,
                RegistryUpdate::verified(RegistryUpdateView::Snapshot {
                    server_seq,
                    rows: snapshot.devices.clone(),
                    retained,
                }),
            )
            .await?;
            state
                .peers
                .replace(&snapshot.devices, |peer| kept.contains(peer));
            let authoritative_peers = snapshot
                .devices
                .iter()
                .filter_map(|row| PublicKey::from_hex(&row.x25519_pubkey_hex).ok())
                .filter(|peer| *peer != local_key)
                .collect::<HashSet<_>>();
            state.replace_authoritative_peers(authoritative_peers);
            state.saw_self_row = false;
            let row_count = snapshot.devices.len();
            for row in snapshot.devices {
                apply_registry_row(
                    ws,
                    host,
                    local_key,
                    serving,
                    state,
                    row,
                    RegistryRowPersistence::SnapshotCommitted,
                )
                .await?;
            }
            if !state.saw_self_row {
                // The barrier snapshot is authoritative and carries every live
                // device, so this device's absence from it means the service is
                // not holding a row for us at all. Nothing downstream fails:
                // `local_candidates` simply stays empty and every ConnectAccept
                // offers the peer no address, which presents to the far end as a
                // peer that cannot be dialled rather than as an error here.
                tracing::warn!(target: "rdv-control", row_count,
                    "the registry snapshot has no row for this device; peers will be offered no address to dial"
                );
            }
        }
        SignedPayload::RegistryDelta(delta) => {
            let server_seq = decimal_u64("registry_delta server_seq", delta.server_seq.as_str())?;
            let removed = matches!(delta.change, fed_core::rdv::RegistryChange::Removed);
            let peer = PublicKey::from_hex(&delta.device.x25519_pubkey_hex).map_err(|error| {
                ControlError::Protocol(format!("registry row has invalid public key: {error}"))
            })?;
            if peer != local_key {
                state.set_authoritative_peer(
                    peer,
                    !matches!(delta.change, fed_core::rdv::RegistryChange::Removed),
                );
                if matches!(
                    delta.change,
                    fed_core::rdv::RegistryChange::Added
                        | fed_core::rdv::RegistryChange::Updated
                        | fed_core::rdv::RegistryChange::Online
                ) {
                    // The peer is back or changed, so a request it ignored
                    // earlier may now be answered: ask again without waiting.
                    state.forget_unanswered_requests(peer);
                }
            }
            host.apply_registry(
                state.qr_binding.as_deref(),
                local_key,
                RegistryUpdate::verified(RegistryUpdateView::Delta {
                    server_seq,
                    change: delta.change,
                    row: delta.device.clone(),
                }),
            )
            .await?;
            if removed {
                state.peers.remove(&peer);
            } else {
                let announced = delta.change == fed_core::rdv::RegistryChange::Online;
                state.peers.update(peer, delta.device.online, announced);
            }
            apply_registry_row(
                ws,
                host,
                local_key,
                serving,
                state,
                delta.device,
                if removed {
                    RegistryRowPersistence::Withdrawn
                } else {
                    RegistryRowPersistence::PerRow
                },
            )
            .await?;
        }
        SignedPayload::ConnectOffer(offer) => {
            let pubkey = PublicKey::from_hex(&offer.from).map_err(|e| {
                ControlError::Protocol(format!("connect_offer.from is not a public key: {e}"))
            })?;
            if !serving || !host.candidate_exchange_allowed(pubkey, true).await {
                return Ok(());
            }
            queue_pending_candidates(state, pubkey, offer.candidates, Some(offer.offer_nonce))?;
            flush_pending_candidates(ws, host, state, pubkey).await?;
        }
        SignedPayload::ConnectAccepted(accepted) => {
            let pubkey = PublicKey::from_hex(&accepted.from).map_err(|e| {
                ControlError::Protocol(format!("connect_accepted.from is not a public key: {e}"))
            })?;
            let answers_outstanding_request = state
                .requested
                .get(&pubkey)
                .is_some_and(|requested| requested.offer_nonce == accepted.offer_nonce);
            if !answers_outstanding_request {
                // An accept answers one connect_request by its offer nonce. One
                // for a request this session no longer holds (superseded,
                // expired, or from an earlier session) carries an older
                // candidate set than the peer's current one, so it is dropped.
                tracing::debug!(target: "rdv-control", peer_id = %pubkey.fingerprint(),
                    "dropping connect_accepted that answers no outstanding connect_request"
                );
                return Ok(());
            }
            let allowed = serving && host.candidate_exchange_allowed(pubkey, false).await;
            if !allowed {
                // Pairing approval can expire while a connect_request is in
                // flight. Drop the accepted candidates and clear this peer's
                // outstanding request and queued connect_request retries.
                state.drop_connect_peer(pubkey);
                return Ok(());
            }
            state.forget_unanswered_requests(pubkey);
            queue_pending_candidates(state, pubkey, accepted.candidates, None)?;
            flush_pending_candidates(ws, host, state, pubkey).await?;
        }
        notice @ SignedPayload::DeviceJoinedReceipt(_) => {
            host.notice(state.qr_binding.as_deref(), notice).await?;
            if state.ack_outbox_retry_at.is_some() && !host.has_pending_join_acks().await? {
                state.ack_outbox_retry_at = None;
            }
        }
        notice @ (SignedPayload::DeviceJoined(_) | SignedPayload::EpochPush(_)) => {
            host.notice(state.qr_binding.as_deref(), notice).await?;
        }
        SignedPayload::Tombstone(tombstone) => {
            let record = LocalTombstoneRecord {
                x25519_pubkey_hex: tombstone.x25519_pubkey_hex.clone(),
                enrollment_id: tombstone.enrollment_id,
                generation: tombstone.generation.clone(),
                supersession_generation: tombstone.supersession_generation.clone(),
                issued_at_ms: tombstone.issued_at_ms,
            };
            // A tombstone the store refused permanently (a different record
            // already stored for this key and generation, or a malformed one)
            // is still acknowledged: its refusal stays in force, and an
            // unacknowledged record would be redelivered and refused again on
            // every reconnect, wedging the control session. Only a storage
            // failure that a retry may fix withholds the acknowledgement.
            host.apply_registry(
                state.qr_binding.as_deref(),
                local_key,
                RegistryUpdate::verified_tombstone(record, removal_self),
            )
            .await?;
            if let Ok(peer) = PublicKey::from_hex(&tombstone.x25519_pubkey_hex) {
                if host.removal_counts(peer).await {
                    state.set_authoritative_peer(peer, false);
                }
            }
            let ack = ClientMessage::TombstoneAck(TombstoneAck {
                seq: state.next_seq()?,
                x25519_pubkey_hex: tombstone.x25519_pubkey_hex,
                generation: tombstone.generation,
            });
            send_client_message(ws, &ack).await?;
        }
        SignedPayload::ResyncRequired(_) => {
            // `resync_required` carries server_seq, and the cursor refuses any
            // such frame before the session's barrier snapshot, so that snapshot
            // has already been applied here. It is the resync the service asks
            // for (rdv-wire.md sections 4 and 5.5): the host applied it as the
            // whole account, so a removal that the service no longer sends still
            // counts, because the device is missing there. Reconnecting would
            // only fetch the same snapshot again.
            tracing::info!(target: "rdv-control",
                "rendezvous sent resync_required; the barrier snapshot already applied in this session is the resync"
            );
        }
    }
    Ok(())
}

/// The service expires a candidate 24h after it was observed, so a registry row
/// whose device has not been seen for longer than that is guaranteed to carry no
/// candidates whatever the device is doing. Past this age an empty candidate list
/// reports absence rather than reachability, which is the only local signal that
/// separates a departed device from a quiet one.
const REGISTRY_ROW_STALE_AFTER_MS: u64 = 24 * 60 * 60 * 1000;

/// Whether a registry row belongs to a peer that only ever dials outward.
///
/// The relay candidate is minted by the rendezvous service itself, so a row
/// carrying nothing else means the device contributed no addresses — there is
/// no publication that could have expired, and the row is COMPLETE rather than
/// degraded. The phone client is exactly this by design: a mobile address changes
/// with every network, is unreachable outside its NAT, and is absent on
/// cellular, so publishing one would store a value stale within hours and
/// actionable by nobody.
///
/// A property of the row rather than a list of devices, so it needs no
/// configuration and cannot drift out of date.
pub fn is_dial_only_row(candidates: &[Candidate]) -> bool {
    matches!(candidates, [only] if only.kind == CandidateKind::Relay)
}

#[derive(Clone, Copy)]
enum RegistryRowPersistence {
    PerRow,
    SnapshotCommitted,
    Withdrawn,
}

async fn apply_registry_row<W, H: ControlHooks>(
    ws: &mut W,
    host: &H,
    local_key: PublicKey,
    serving: bool,
    state: &mut SessionState,
    row: RegistryRow,
    persistence: RegistryRowPersistence,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let pubkey = PublicKey::from_hex(&row.x25519_pubkey_hex)
        .map_err(|e| ControlError::Protocol(format!("registry row has invalid public key: {e}")))?;
    if pubkey == local_key {
        // The server-stamped self row supplies the addresses carried in accepts.
        let kinds = row
            .candidates
            .iter()
            .map(|candidate| match candidate.kind {
                CandidateKind::Lan => "lan",
                CandidateKind::Public => "public",
                CandidateKind::Relay => "relay",
            })
            .collect::<Vec<_>>()
            .join(",");
        let kinds = if kinds.is_empty() {
            "none"
        } else {
            kinds.as_str()
        };
        tracing::info!(target: "rdv-control", count = row.candidates.len(), kinds = %kinds,
            "rendezvous mirror of this device"
        );
        state.local_candidates = row.candidates;
        state.saw_self_row = true;
        // Each own-row delta answers one update. The startup snapshot can
        // carry the pre-update row, so only deltas count toward releasing accepts.
        if matches!(persistence, RegistryRowPersistence::PerRow)
            && state.self_row_echoes.acknowledge()
        {
            retry_pending_candidates(ws, host, state).await?;
        }
        return Ok(());
    }
    if matches!(persistence, RegistryRowPersistence::Withdrawn) {
        // The host has already taken the device out of its list. Handing on its
        // last row would put it back.
        return Ok(());
    }
    let peer_name = host.peer_name(pubkey);
    // An old, empty row cannot tell a dialer how to reach this device. The
    // single service-minted relay marker is expected for a dial-only device.
    let last_seen = row.last_seen_ms.as_str().parse::<u64>().ok();
    let now_ms = unix_now_ms();
    let dial_only = is_dial_only_row(&row.candidates);
    let stale_hours = last_seen
        .filter(|_| !dial_only)
        .filter(|seen| now_ms.saturating_sub(*seen) > REGISTRY_ROW_STALE_AFTER_MS)
        .map(|seen| now_ms.saturating_sub(seen) / (60 * 60 * 1000));
    match stale_hours {
        Some(hours) if row.candidates.is_empty() => tracing::warn!(target: "rdv-control",
            peer_id = %pubkey.fingerprint(), name = %peer_name, hours = hours,
            "a peer in the registry has no candidates and has not been seen for longer than \
             the candidate lifetime; it may have joined another account",
        ),
        _ => tracing::info!(target: "rdv-control",
            peer_id = %pubkey.fingerprint(), name = %peer_name, count = row.candidates.len(),
            "rendezvous discovered a peer"
        ),
    }
    if !matches!(persistence, RegistryRowPersistence::PerRow) {
        host.snapshot_row_committed(&row).await;
    }
    if serving
        && lower_pubkey_initiates(local_key, pubkey)
        && state.authoritative_peers.contains(&pubkey)
        && !state.requested.contains_key(&pubkey)
        && !state.connect_retry_set.contains(&pubkey)
    {
        if host.asks_for_candidates(pubkey) {
            state.unasked_peers.remove(&pubkey);
            send_connect_request(ws, state, pubkey).await?;
        } else {
            state.unasked_peers.insert(pubkey);
        }
    }
    Ok(())
}

async fn drain_ack_outbox<W, H: ControlHooks>(
    ws: &mut W,
    host: &H,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let rows = host.ack_outbox().await?;
    let pending = !rows.is_empty();
    write_join_acks(ws, state, rows).await?;
    state.ack_outbox_retry_at = pending.then(|| Instant::now() + ACK_OUTBOX_RETRY_INTERVAL);
    Ok(())
}

pub async fn write_notice_ack<W, F>(
    ws: &mut W,
    state: &mut SessionState,
    notice: SignedPayload,
    persist: impl FnOnce(SignedPayload) -> F,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
    F: std::future::Future<Output = Result<bool, ControlError>>,
{
    // A receipt suppresses service replay, so send it only after persistence.
    if persist(notice.clone()).await? {
        let ack = notice
            .notice_context()
            .expect("typed device notice")
            .ack(state.next_seq()?);
        send_client_message(ws, &ack).await?;
    }
    Ok(())
}

pub async fn write_join_acks<W>(
    ws: &mut W,
    state: &mut SessionState,
    join_events: Vec<String>,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    for join_event_id in join_events {
        let ack = ClientMessage::DeviceJoinedAck(DeviceJoinedAck {
            seq: state.next_seq()?,
            join_event_id,
        });
        send_client_message(ws, &ack).await?;
    }
    Ok(())
}

#[cfg(test)]
mod proxy_fault_tests {
    use super::*;

    #[test]
    fn two_consecutive_proxy_faults_are_needed_and_any_other_outcome_resets_them() {
        let mut faults = ProxyFaults::default();
        assert_eq!(faults.observe(Some(Fault::ProxyUnreachable)), None);
        assert_eq!(faults.observe(None), None);
        assert_eq!(faults.observe(Some(Fault::ProxyUnreachable)), None);
        assert_eq!(
            faults.observe(Some(Fault::ProxyWantsSignIn)),
            Some(Fault::ProxyWantsSignIn)
        );
        assert_eq!(
            faults.observe(Some(Fault::ProxyRefused)),
            Some(Fault::ProxyRefused)
        );
        assert_eq!(faults.observe(None), None);
        assert_eq!(faults.observe(Some(Fault::ProxyRefused)), None);
    }
}
