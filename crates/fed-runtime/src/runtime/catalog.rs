use super::*;

impl std::fmt::Display for RemoteEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inbound(addr) => write!(f, "from {addr}"),
            Self::Outbound(addr) => write!(f, "to {addr}"),
            Self::Relay => f.write_str("via relay"),
            Self::Unknown => f.write_str("from unknown"),
        }
    }
}

impl<T> SessionStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub(super) fn forwarder_output_channel() -> (
    mpsc::Sender<OutboundCallFrame>,
    mpsc::Receiver<OutboundCallFrame>,
) {
    mpsc::channel(FORWARDER_OUTPUT_CHANNEL_CAPACITY)
}

pub(super) fn peer_receives_provides(class: Option<DeviceClass>) -> bool {
    matches!(
        class,
        Some(DeviceClass::Phone | DeviceClass::Sim | DeviceClass::App)
    )
}

/// Build the per-daemon catalog-parse concurrency limiter shared across peers.
pub fn new_catalog_parse_permits() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(CATALOG_PARSE_CONCURRENCY))
}

/// Build the per-daemon catalog body pool shared by every session driver.
pub fn new_catalog_credit_pool() -> CatalogCreditPool {
    CatalogCreditPool::new(CATALOG_RETAINED_BODY_BYTE_LIMIT)
}

pub fn new_startup_buffer_budget() -> Arc<StartupBufferBudget> {
    Arc::new(StartupBufferBudget::new(STARTUP_BUFFER_PROCESS_BYTE_LIMIT))
}

/// Create the retained process-wide catalog stream. `None` is preserved until
/// startup obtains a real daemon catalog; an empty synthetic snapshot is unsafe
/// because peers would interpret it as a re-export withdrawal.
pub fn new_catalog_watch() -> watch::Sender<CatalogWatchValue> {
    watch::channel(None).0
}

impl Shared {
    fn catalog_poll_interval(&self) -> Duration {
        let keepalive_ms = self
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .map(|(_, keepalive)| *keepalive)
            .min()
            .unwrap_or(DEFAULT_KEEPALIVE_MS);
        Duration::from_millis(keepalive_ms)
    }

    pub(super) fn register_active_peer(&self, peer: &Peer) {
        let fingerprint = peer.public_key.fingerprint();
        self.active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                fingerprint,
                (
                    std::ptr::from_ref(peer) as usize,
                    peer.keepalive_interval_ms,
                ),
            );
        self.catalog_hub_wake.notify_one();
    }

    pub(super) fn unregister_active_peer(&self, peer: &Peer) {
        let fingerprint = peer.public_key.fingerprint();
        let mut active = self
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if active
            .get(&fingerprint)
            .is_some_and(|(owner, _)| *owner == std::ptr::from_ref(peer) as usize)
        {
            active.remove(&fingerprint);
            drop(active);
            self.catalog_hub_wake.notify_one();
        }
    }
}

pub(super) async fn publish_catalog_if_changed(
    shared: &Shared,
    mut local: LocalCatalog,
) -> Result<(), String> {
    // The daemon generation also advances for remote re-exports registered
    // under the fed: prefix. Those entries are not part of the WAN projection.
    local
        .modules
        .sort_unstable_by(|a, b| a.module_id.cmp(&b.module_id));
    local.outbound_projection_revision = Some(match shared.catalog_tx.borrow().as_ref() {
        Some(Ok(current)) => {
            let revision = current
                .outbound_projection_revision
                .unwrap_or(current.generation);
            if current.modules == local.modules {
                revision
            } else {
                revision.wrapping_add(1)
            }
        }
        _ => 0,
    });
    let catalog_changed = !matches!(
        &*shared.catalog_tx.borrow(),
            Some(Ok(current)) if current.generation == local.generation
                && current.sharing == local.sharing && current.drain_offers == local.drain_offers
    );
    let changed = catalog_changed
        || !matches!(
            &*shared.catalog_tx.borrow(),
            Some(Ok(current)) if current.phone_declarations == local.phone_declarations
        );
    let sharing = shared.sharing.clone();
    let store = Arc::clone(&shared.store);
    let catalog_tx = shared.catalog_tx.clone();
    let health = Arc::clone(&shared.health);
    crate::blocking::run_blocking("sharing catalog publication", move || {
        // Even checking for pending retries can wait behind a device's store
        // transaction, so do not take the sharing lock on the catalog worker.
        if !changed && !sharing.needs_access_retry() {
            return;
        }
        // A failed read of a module's declarations can succeed on retry
        // without changing the catalog generation.
        // Install the access catalog before any peer sees this catalog.
        if changed {
            sharing.install_catalog(&store, &local, catalog_changed);
        }
        sharing.retry_pending_access(&store);
        if changed {
            let registration = local.target_pin("ckbus");
            catalog_tx.send_modify(|current| {
                health.hub_bus_readiness.registration_changed(
                    super::hub::ckbus_target_pin(current).as_ref(),
                    registration.as_ref(),
                );
                *current = Some(Ok(Arc::new(local)));
            });
        }
    })
    .await
    .map_err(|error| {
        shared
            .store
            .management_signals
            .set_automatic_shares(Vec::new());
        error.to_string()
    })
}

fn record_successful_catalog_poll(shared: &Shared) {
    shared.health.set_last_successful_poll_ms(unix_now_ms());
}

/// Report frames the SDK dropped since the previous sample.
///
/// See [`crate::subc::DroppedFrameCounts`] for what each counter means. Route
/// frames dropped around a route ending are frames that were still in flight
/// when callosum or the daemon closed a route, logged at DEBUG; route frames
/// with no ending to explain them, and dropped pushes, stay WARN. Logged here
/// because nothing on the wire says a push was dropped. `prefrontal`
/// declares `emits_push: true` on a role and is exposed to the phone peers,
/// so a push WARN is the evidence that an exposed operation pushes.
fn report_dropped_frames(shared: &Shared, watch: &mut crate::subc::DroppedFrameWatch) {
    let report = watch.sample(
        shared.dispatch.dropped_frame_counts(),
        shared.dispatch.route_endings(),
    );
    log_dropped_frames(&report);
}

/// Frames a route ending explains are routine and go to DEBUG; route frames
/// nothing explains, and any dropped push, are WARN.
pub(crate) fn log_dropped_frames(report: &crate::subc::DroppedFrameReport) {
    if report.late_route_frames > 0 {
        tracing::debug!(target: "runtime", frame_count = report.late_route_frames,
            route_ending_count = report.route_endings,
            "subc dropped frames for routes it had already let go, while callosum or the daemon ended routes in this or the previous catalog read period. Frames still in flight when a route closes, such as a module's answer to the cancel of a subscription callosum ended, are dropped this way; the calls and subscriptions on those routes had already ended.");
    }
    if report.unexplained_route_frames > 0 {
        tracing::warn!(target: "runtime", frame_count = report.unexplained_route_frames,
            "subc dropped frames for routes it no longer holds, and neither callosum nor the daemon ended a route in this or the previous catalog read period, so where they came from is not known. A request still waiting on such a route ends with an error; no call returns a success with these frames missing.");
    }
    if report.pushes_no_receiver > 0 || report.pushes_receiver_full > 0 || report.control_pushes > 0
    {
        tracing::warn!(target: "runtime", no_receiver_count = report.pushes_no_receiver,
            receiver_full_count = report.pushes_receiver_full,
            control_push_count = report.control_pushes,
            "subc dropped module pushes that had no receiver or a full one, or daemon control pushes that the control-push log did not take in time, since the last catalog read. Callosum relays no module pushes, so a federated call whose module pushed returned without those pushes.");
    }
}

/// Obtain a real initial catalog before any peer runtime can become established.
pub async fn seed_catalog_hub(shared: &Shared) -> Result<(), String> {
    for attempt in 1..=CATALOG_SEED_ATTEMPTS {
        match shared
            .catalog
            .list_for_provider(&shared.own_module_id)
            .await
        {
            Ok(local) => {
                record_successful_catalog_poll(shared);
                publish_catalog_if_changed(shared, local).await?;
                return Ok(());
            }
            Err(CatalogClientError::IncompatibleDaemon(message)) => {
                return Err(format!(
                    "catalog daemon is incompatible; refusing startup: {message}"
                ));
            }
            Err(error) if attempt < CATALOG_SEED_ATTEMPTS => {
                tracing::warn!(target: "runtime", attempt, attempt_count = CATALOG_SEED_ATTEMPTS,
                    %error,
                    "could not read the module catalog at startup; will retry");
                sleep(CATALOG_SEED_RETRY_DELAY).await;
            }
            Err(error) => {
                return Err(format!(
                    "startup catalog.list failed after {CATALOG_SEED_ATTEMPTS} attempts: {error}"
                ));
            }
        }
    }
    unreachable!("the bounded startup catalog loop always returns")
}

async fn run_catalog_hub(shared: Arc<Shared>) {
    run_catalog_hub_loop(shared, None).await;
}

const CATALOG_WATCH_BACKSTOP: Duration = Duration::from_secs(300);

async fn refresh_catalog(shared: &Shared) -> Result<Result<(), String>, CatalogClientError> {
    let local = shared
        .catalog
        .list_for_provider(&shared.own_module_id)
        .await?;
    record_successful_catalog_poll(shared);
    Ok(publish_catalog_if_changed(shared, local).await)
}

async fn run_access_choice_retries(shared: &Shared) {
    let policy = &crate::backoff::CONTROL_RECONNECT;
    loop {
        tokio::select! {
            () = shared.shutdown.cancelled() => return,
            () = shared.sharing.access_retry_requested() => {}
        }
        // A healthy catalog watch can be quiet for minutes. Retry choices
        // independently of the catalog, with backoff only on repeated failure.
        let mut backoff = policy.initial;
        loop {
            let sharing = shared.sharing.clone();
            let store = Arc::clone(&shared.store);
            let pending =
                run_supervised_blocking(shared, "device access choice retry", move || {
                    sharing.retry_pending_access(&store);
                    sharing.needs_access_retry()
                })
                .await;
            if !matches!(pending, Ok(true)) {
                break;
            }
            tokio::select! {
                () = shared.shutdown.cancelled() => return,
                () = tokio::time::sleep(policy.delay(backoff)) => {}
            }
            backoff = (backoff * 2).min(policy.cap);
        }
    }
}

pub(super) async fn run_catalog_hub_loop(
    shared: Arc<Shared>,
    mut before_incompatible_cancel: Option<BeforeIncompatibleCancel>,
) {
    let mut cadence = shared.catalog_poll_interval();
    let mut next_poll = tokio::time::Instant::now() + cadence;
    let mut subscription: Option<subc_client_rs::CatalogSubscription> = None;
    let mut watch_live = false;
    let mut generation = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .and_then(|value| value.as_ref().ok())
        .map(|catalog| catalog.generation);
    let policy = &crate::backoff::CONTROL_RECONNECT;
    let mut backoff = policy.initial;
    // Retry delay for a failed catalog read while the watch is live.
    let mut list_backoff = policy.initial;
    let mut subscribe = Box::pin(shared.dispatch.catalog_watch());
    let mut retry_at = tokio::time::Instant::now();
    let mut read: Option<std::pin::Pin<Box<_>>> = None;
    let mut pending = false;
    let access_retries = run_access_choice_retries(&shared);
    tokio::pin!(access_retries);
    // Seeded from the live counters rather than from zero: the consumer has
    // already served the startup catalog reads by this point, so a zero seed
    // would report their drops as though they had just happened.
    let mut dropped_frames = crate::subc::DroppedFrameWatch::new(
        shared.dispatch.dropped_frame_counts(),
        shared.dispatch.route_endings(),
    );

    loop {
        tokio::select! {
            // Drain ready generations before completing a read, so a burst
            // retains only one follow-up read, not one per buffered event.
            biased;
            () = shared.shutdown.cancelled() => return,
            () = &mut access_retries => return,
            event = async {
                match subscription.as_mut() {
                    Some(subscription) => subscription.next().await,
                    None => std::future::pending().await,
                }
            } => {
                match event {
                    Ok(Some(update)) => {
                        #[cfg(test)]
                        shared.catalog.record_watch_generation(update.generation);
                        if !watch_live {
                            watch_live = true;
                            cadence = CATALOG_WATCH_BACKSTOP;
                            next_poll = tokio::time::Instant::now() + cadence;
                        }
                        backoff = policy.initial;
                        if generation != Some(update.generation) {
                            generation = Some(update.generation);
                            pending = true;
                        }
                    }
                    ended => {
                        // INFO, not WARN: the watch ends on every daemon
                        // restart and every callosum shutdown, and polling
                        // covers the gap until it reopens.
                        if let Err(error) = ended {
                            log_watch_ended(&error);
                        }
                        subscription = None;
                        let was_live = watch_live;
                        watch_live = false;
                        // Reopening must refresh even if a restarted daemon
                        // reuses the generation seen on the old connection.
                        generation = None;
                        cadence = shared.catalog_poll_interval();
                        let fallback = tokio::time::Instant::now() + cadence;
                        next_poll = if was_live { fallback } else { next_poll.min(fallback) };
                        retry_at = tokio::time::Instant::now() + policy.delay(backoff);
                        backoff = (backoff * 2).min(policy.cap);
                        subscribe = Box::pin(shared.dispatch.catalog_watch());
                    }
                }
            }
            result = async {
                tokio::time::sleep_until(retry_at).await;
                subscribe.as_mut().await
            }, if subscription.is_none() => {
                match result {
                    Ok(opened) => subscription = Some(opened),
                    Err(error) => {
                        log_watch_unavailable(&error);
                        generation = None;
                        retry_at = tokio::time::Instant::now() + policy.delay(backoff);
                        backoff = (backoff * 2).min(policy.cap);
                        subscribe = Box::pin(shared.dispatch.catalog_watch());
                    }
                }
            }
            () = shared.catalog_hub_wake.notified() => {
                let updated = if watch_live { CATALOG_WATCH_BACKSTOP } else { shared.catalog_poll_interval() };
                if updated != cadence {
                    cadence = updated;
                    next_poll = next_poll.min(tokio::time::Instant::now() + cadence);
                }
            }
            () = shared.dispatch.catalog_refresh_requested.notified() => pending = true,
            () = tokio::time::sleep_until(next_poll) => {
                next_poll = tokio::time::Instant::now() + cadence;
                pending = true;
            }
            result = async {
                match read.as_mut() {
                    Some(read) => read.await,
                    None => std::future::pending().await,
                }
            } => {
                read = None;
                match result {
                    Ok(publication) => {
                        if shared.catalog.phone_declarations_incomplete() {
                            next_poll = next_poll.min(tokio::time::Instant::now() + policy.delay(list_backoff));
                            list_backoff = (list_backoff * 2).min(policy.cap);
                        } else {
                            list_backoff = policy.initial;
                        }
                        if let Err(error) = publication {
                            log_publication_failed(&error);
                            shared.shutdown.cancel();
                            return;
                        }
                    }
                    Err(CatalogClientError::IncompatibleDaemon(message)) => {
                        log_incompatible_daemon(&message);
                        shared.store.management_signals.set_automatic_shares(Vec::new());
                        shared.catalog_tx.send_modify(|current| {
                            shared.health.hub_bus_readiness.registration_changed(
                                super::hub::ckbus_target_pin(current).as_ref(), None,
                            );
                            *current = Some(Err(IncompatibleTerminal { message }));
                        });
                        if let Some(hook) = before_incompatible_cancel.take() {
                            let _ = hook.published.send(());
                            let _ = hook.release.await;
                        }
                        shared.shutdown.cancel();
                        return;
                    }
                    Err(error) => {
                        log_catalog_unread(&error);
                        // A live watch reports each generation once, so the
                        // change behind this read is not signalled again and the
                        // next scheduled read is the five-minute backstop. Retry
                        // with a short backoff instead. Without a live watch the
                        // keepalive cadence already retries soon.
                        if watch_live {
                            next_poll = next_poll
                                .min(tokio::time::Instant::now() + policy.delay(list_backoff));
                            list_backoff = (list_backoff * 2).min(policy.cap);
                        }
                    }
                }
            }
        }
        if pending && read.is_none() {
            report_dropped_frames(&shared, &mut dropped_frames);
            read = Some(Box::pin(refresh_catalog(&shared)));
            pending = false;
            next_poll = tokio::time::Instant::now() + cadence;
        }
    }
}

fn log_watch_ended(error: &impl std::fmt::Display) {
    tracing::info!(target: "runtime", %error,
        "the watch on the module catalog ended; polling until recovery");
}

fn log_watch_unavailable(error: &impl std::fmt::Display) {
    tracing::debug!(target: "runtime", %error,
        "the watch on the module catalog is unavailable; polling until recovery");
}

fn log_publication_failed(error: &impl std::fmt::Display) {
    tracing::error!(target: "runtime", %error, "catalog publication task failed; stopping");
}

fn log_incompatible_daemon(message: &str) {
    tracing::error!(target: "runtime", error = message,
        "the daemon's catalog has an incompatible wire version; refusing to retry");
}

fn log_catalog_unread(error: &impl std::fmt::Display) {
    tracing::warn!(target: "runtime", %error, "could not read the module catalog");
}

/// Spawn the single catalog poller and a supervisor that makes a poller panic
/// process-fatal instead of silently freezing catalog updates for every peer.
pub fn spawn_catalog_hub(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    let hub = tokio::spawn(run_catalog_hub(shared));
    tokio::spawn(async move {
        match hub.await {
            Ok(()) => {}
            Err(error) if error.is_panic() => {
                tracing::error!(target: "runtime", %error, "process-wide catalog hub panicked");
                // Deployment is assumed to have an external daemon supervisor
                // that restarts aborted modules; without one, a loud stop is still
                // safer and more diagnosable than a silently frozen catalog.
                std::process::abort();
            }
            Err(error) => {
                tracing::error!(target: "runtime", %error,
                    "process-wide catalog hub stopped unexpectedly");
            }
        }
    })
}
