use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{bucket_key, fingerprint, result::State, Context, Record, Refusal};
use futures_util::StreamExt as _;
use serde_json::json;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    keybook::FleetKeyBook,
    protocol::{decode_record, prefilter, Decision, Meta, PERMISSIONS},
    settings::{self, SettingDelivery, SettingsAttempt, SettingsSweep},
    Bucket, BucketEntry, FleetCarrier, FleetLease, Guard, Guards, REVOKE, SETTING,
};
use crate::{blocking::run_blocking, store::SeenFleetContainer};

const FLEET_REFRESH: Duration = Duration::from_secs(3600);
const IDENTITY_RETRY: Duration = Duration::from_secs(1);
const IDENTITY_RETRY_MAX: Duration = Duration::from_secs(60);
const DELIVERY_RETRY: Duration = Duration::from_secs(600);
const REOPEN: Duration = Duration::from_secs(5);

impl FleetCarrier {
    pub async fn run(self: Arc<Self>, stop: CancellationToken) {
        tokio::select! {
            biased;
            () = stop.cancelled() => {},
            () = async {
                tokio::join!(
                    self.refresh_identity(),
                    self.drive_records(),
                    self.drive_results(),
                    self.drive_hub(),
                    self.drive_outbox(),
                    self.drive_republish(),
                    self.track_keys(),
                    self.membership.run(),
                );
            } => {},
        }
        if let Some(lease) = self.active() {
            lease.cancelled.cancel();
        }
        if let Some(hub) = &self.hub {
            hub.close();
        }
    }

    /// Read the fleet hourly, and soon again after a read that failed.
    async fn refresh_identity(self: &Arc<Self>) {
        let mut backoff = IDENTITY_RETRY;
        let mut next = Instant::now();
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(next) => {
                    if self.refresh_fleet().await {
                        backoff = IDENTITY_RETRY;
                        next = Instant::now() + FLEET_REFRESH;
                    } else {
                        next = Instant::now() + backoff;
                        backoff = (backoff * 2).min(IDENTITY_RETRY_MAX);
                    }
                }
                () = self.identity_retry.notified() => {
                    next = next.min(Instant::now() + backoff);
                }
            }
        }
    }

    /// Read which fleet this computer is in. Returns whether the answer is in
    /// force; a failed read changes nothing.
    pub(super) async fn refresh_fleet(self: &Arc<Self>) -> bool {
        let _read = self.identity_read.lock().await;
        let current = self.identity.current().await;
        let carrier = self.clone();
        run_blocking("fleet identity fence", move || carrier.set_fleet(current))
            .await
            .unwrap_or(false)
    }

    /// A vault that can't answer hasn't said that this computer left its
    /// fleet, so only a successful read ends the current one.
    pub(super) fn set_fleet(&self, current: Result<Option<String>, String>) -> bool {
        let current = match current {
            Ok(current) => current,
            Err(error) => {
                tracing::debug!(target: "runtime", %error, "could not read the current fleet; keeping the last answer");
                return false;
            }
        };
        let mut generation = self.fence.lock().unwrap_or_else(|p| p.into_inner());
        let old = self.active();
        let unchanged = old.as_ref().map(|old| &old.id) == current.as_ref();
        if unchanged && old.is_some() {
            return true;
        }
        if let Some(old) = old {
            old.cancelled.cancel();
            self.current.send_replace(None);
        }
        let fenced = self.store.fleet_drop_other_outboxes(current.as_deref());
        if let Err(error) = &fenced {
            tracing::warn!(target: "runtime", %error, "could not fence the old fleet's outbox");
        } else {
            *generation = generation.wrapping_add(1);
            self.current.send_replace(current.map(|id| FleetLease {
                id,
                generation: *generation,
                cancelled: CancellationToken::new(),
            }));
        }
        if !unchanged {
            self.recut();
            self.signal();
        }
        fenced.is_ok()
    }

    async fn track_keys(self: &Arc<Self>) {
        let mut pairing = self.store.management_signals.subscribe_pairing();
        let mut hub = self.store.management_signals.subscribe_hub();
        let mut members = self.membership.changes();
        let external = self
            .store
            .external_revision(crate::management_watch::LOCAL_BACKSTOP);
        let mut external_changes = external.changes();
        let mut own = self
            .runtime
            .as_ref()
            .map(|runtime| runtime.announced_own_key_changes());
        loop {
            let carrier = self.clone();
            if let Ok(Ok(book)) = run_blocking("refresh fleet keys", move || carrier.book()).await {
                if let Some(lease) = self.active() {
                    let mut results = self.results.lock().unwrap_or_else(|p| p.into_inner());
                    if results.fleet == lease.id {
                        results.recheck(&lease, &book);
                    }
                }
                self.signal();
            }
            tokio::select! {
                _ = pairing.changed() => {},
                _ = hub.changed() => {},
                _ = members.changed() => {},
                _ = external_changes.changed() => {},
                () = async {
                    match own.as_mut() {
                        Some(changes) => { let _ = changes.changed().await; }
                        None => std::future::pending().await,
                    }
                } => {},
            }
        }
    }

    pub(super) async fn drive_records(self: &Arc<Self>) {
        let Some(bucket) = &self.bucket else { return };
        let mut requested = self.cut_requested.subscribe();
        let mut guards = self.guards.clone();
        loop {
            requested.borrow_and_update();
            let registrations = guards.borrow_and_update().clone();
            if let Some(lease) = self.active() {
                let run = async {
                    let cut = bucket.watch(&lease.id, Bucket::Records, "").await?;
                    self.record_cut(&lease, &registrations, cut).await
                };
                tokio::select! {
                    biased;
                    _ = requested.changed() => continue,
                    _ = guards.changed() => continue,
                    () = lease.cancelled.cancelled() => continue,
                    result = run => if let Err(error) = result { tracing::debug!(target: "runtime", %error, "fleet records watch lost its cut"); },
                }
            }
            tokio::select! { _ = requested.changed() => {}, _ = guards.changed() => {}, () = tokio::time::sleep(REOPEN) => {} }
        }
    }

    async fn drive_results(self: &Arc<Self>) {
        let Some(bucket) = &self.bucket else { return };
        let mut requested = self.cut_requested.subscribe();
        loop {
            requested.borrow_and_update();
            if let Some(lease) = self.active() {
                let run = async {
                    let cut = bucket.watch(&lease.id, Bucket::Results, "").await?;
                    self.observe_results(&lease, cut.entries).await?;
                    let mut changes = cut.changes;
                    while let Some(entry) = changes.next().await {
                        self.observe_results(&lease, vec![entry?]).await?;
                    }
                    Ok::<_, String>(())
                };
                tokio::select! {
                    biased;
                    _ = requested.changed() => continue,
                    () = lease.cancelled.cancelled() => continue,
                    result = run => if let Err(error) = result { tracing::debug!(target: "runtime", %error, "fleet results watch interrupted"); },
                }
            }
            tokio::select! { _ = requested.changed() => {}, () = tokio::time::sleep(REOPEN) => {} }
        }
    }

    async fn observe_results(
        self: &Arc<Self>,
        lease: &FleetLease,
        entries: Vec<BucketEntry>,
    ) -> Result<(), String> {
        let carrier = self.clone();
        let lease = lease.clone();
        run_blocking("verify fleet results", move || {
            let keys = carrier.book()?;
            let mut results = carrier.results.lock().unwrap_or_else(|p| p.into_inner());
            // Checked with the results held: a later fleet's results replace
            // these, never the other way round.
            if !carrier.is_current(&lease) {
                return Ok::<_, String>(());
            }
            if results.fleet != lease.id {
                *results = super::status::Results::default();
                results.fleet.clone_from(&lease.id);
            }
            for entry in entries {
                results.observe(&lease, &keys, entry);
            }
            carrier.signal();
            Ok(())
        })
        .await
        .map_err(|error| error.to_string())??;
        Ok(())
    }

    async fn record_cut(
        self: &Arc<Self>,
        lease: &FleetLease,
        guards: &Guards,
        cut: super::BucketCut,
    ) -> Result<(), String> {
        let through = cut.through;
        let mut changes = cut.changes;
        let initial: Arc<[BucketEntry]> = cut.entries.into();
        let mut inventory = BTreeMap::<String, BucketEntry>::new();
        let mut sent = BTreeSet::new();
        let mut attempts = BTreeMap::<String, Instant>::new();
        let mut settings_attempt = None::<SettingsAttempt>;
        let mut changed = self.changed.subscribe();
        for entry in initial.iter() {
            self.republish_deleted(lease, guards, entry).await?;
        }
        loop {
            changed.borrow_and_update();
            // An error queued behind the initial snapshot invalidates its barrier.
            while let Some(next) = futures_util::FutureExt::now_or_never(changes.next()) {
                self.apply_update(
                    lease,
                    guards,
                    &mut inventory,
                    next.ok_or("fleet records watch ended")??,
                )
                .await?;
            }
            let sweep = {
                let carrier = self.clone();
                let initial = initial.clone();
                let updated: Vec<_> = inventory.values().cloned().collect();
                let lease = lease.clone();
                let guards = guards.clone();
                run_blocking("fleet record pre-filter", move || {
                    carrier.scan(&lease, &guards, &initial, &updated)
                })
                .await
                .map_err(|error| error.to_string())??
            };
            let mut changed_status = false;
            for delivery in sweep.deliveries {
                if attempts
                    .get(&delivery.hash)
                    .is_some_and(|last| last.elapsed() < DELIVERY_RETRY)
                {
                    continue;
                }
                attempts.insert(delivery.hash.clone(), Instant::now());
                if lease.cancelled.is_cancelled() {
                    return Ok(());
                }
                let _receipt = self.begin_delivery(lease, &delivery);
                if self
                    .caller
                    .call(
                        &delivery.guard,
                        "fleet.record_deliver",
                        json!({"container_b64url":URL_SAFE_NO_PAD.encode(&delivery.bytes)}),
                    )
                    .await
                    .is_ok()
                {
                    self.stamp_delivery(lease, &delivery).await?;
                } else {
                    tracing::debug!(target: "runtime", issuer = %delivery.guard.module, "fleet record delivery awaits retry");
                }
                changed_status = true;
            }
            if sweep.changed || changed_status {
                self.signal();
            }
            // A watch can end while the guard is handling a delivery. Check
            // it again before announcing that this cut is safe to act on.
            if let Some(next) = futures_util::FutureExt::now_or_never(changes.next()) {
                self.apply_update(
                    lease,
                    guards,
                    &mut inventory,
                    next.ok_or("fleet records watch ended")??,
                )
                .await?;
                continue;
            }
            if !sweep.held_revoke {
                for guard in guards
                    .values()
                    .filter(|guard| guard.ready && !sweep.blocked.contains(&guard.module))
                {
                    if sent.contains(&guard.module) {
                        continue;
                    }
                    if lease.cancelled.is_cancelled() {
                        return Ok(());
                    }
                    // A watch can wait silently for a lost bucket to return.
                    // Require a live read before telling a guard its records are caught up.
                    let bucket = self.bucket.as_ref().ok_or("hub unavailable")?;
                    bucket.get(&lease.id, Bucket::Records, "revoke").await?;
                    // The guard may adopt a new fleet while this call is in
                    // flight; naming the cut's fleet lets it ignore a
                    // caught-up that belongs to the old one.
                    let params = json!({"through":through, "fleet_id":lease.id});
                    if self
                        .caller
                        .call(guard, "fleet.records_caught_up", params)
                        .await
                        .is_ok()
                    {
                        sent.insert(guard.module.clone());
                    }
                }
            }
            let settings_available = self.settings_available();
            if settings_available
                && settings_attempt
                    .as_ref()
                    .is_none_or(|last| last.due(&sweep.settings))
            {
                let mut attempt = SettingsAttempt::new(&sweep.settings);
                let result = self.deliver_settings(lease, sweep.settings).await;
                attempt.finished(&result, DELIVERY_RETRY);
                settings_attempt = Some(attempt);
                if let Err(error) = result {
                    tracing::debug!(target: "runtime", ?error, "fleet settings delivery did not get a usable reply");
                }
            }
            let mut retry_at = Instant::now() + sweep.next_check;
            if settings_available {
                if let Some(deadline) = settings_attempt
                    .as_ref()
                    .and_then(SettingsAttempt::deadline)
                {
                    retry_at = retry_at.min(deadline);
                }
            }
            tokio::select! {
                biased;
                next = changes.next() => self.apply_update(lease, guards, &mut inventory, next.ok_or("fleet records watch ended")??).await?,
                _ = changed.changed() => {},
                () = tokio::time::sleep_until(retry_at) => {},
            }
        }
    }

    async fn apply_update(
        self: &Arc<Self>,
        lease: &FleetLease,
        guards: &Guards,
        inventory: &mut BTreeMap<String, BucketEntry>,
        entry: BucketEntry,
    ) -> Result<(), String> {
        if entry.bytes.is_none() {
            self.republish_deleted(lease, guards, &entry).await?;
            if !entry.key.starts_with("setting.") {
                return Ok(());
            }
        }
        inventory.insert(entry.key.clone(), entry);
        Ok(())
    }

    fn begin_delivery(&self, lease: &FleetLease, delivery: &Delivery) -> Receipt<'_> {
        // A guard can report from inside its delivery handler, before the
        // terminal reply allows us to persist the delivery receipt.
        *self.delivering.lock().unwrap_or_else(|p| p.into_inner()) = Some(InFlight {
            generation: lease.generation,
            record: delivery.record.clone(),
            guard: delivery.guard.clone(),
        });
        Receipt(self)
    }

    pub(super) fn in_flight_record(
        &self,
        lease: &FleetLease,
        guard: &Guard,
        id: &str,
        digest: &str,
    ) -> Option<Vec<u8>> {
        let inflight = self.delivering.lock().unwrap_or_else(|p| p.into_inner());
        let flight = inflight.as_ref()?;
        if flight.generation != lease.generation
            || &flight.guard != guard
            || fingerprint(&flight.record) != digest
        {
            return None;
        }
        let record = Record::decode(&flight.record).ok()?;
        (Meta::from_record(&record)?.id == id).then(|| flight.record.clone())
    }

    async fn stamp_delivery(
        self: &Arc<Self>,
        lease: &FleetLease,
        delivery: &Delivery,
    ) -> Result<(), String> {
        let carrier = self.clone();
        let lease = lease.clone();
        let hash = delivery.hash.clone();
        let guard = delivery.guard.clone();
        run_blocking("fleet delivery receipt", move || {
            carrier
                .while_current(&lease, || {
                    if !carrier.is_live(&guard) {
                        return Ok(());
                    }
                    carrier.store.fleet_delivered(
                        &lease.id,
                        &hash,
                        &guard.token(),
                        fed_core::time::now_ms(),
                    )
                })
                .unwrap_or(Ok(()))
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
    }

    pub(super) fn scan(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        initial: &[BucketEntry],
        updated: &[BucketEntry],
    ) -> Result<Sweep, String> {
        let book = self.book()?;
        self.scan_with_book(lease, guards, initial, updated, &book)
    }

    pub(super) fn scan_with_book(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        initial: &[BucketEntry],
        updated: &[BucketEntry],
        book: &FleetKeyBook,
    ) -> Result<Sweep, String> {
        if lease.cancelled.is_cancelled() {
            return Err("fleet changed".into());
        }
        let now = fed_core::time::now_ms();
        let mut sweep = Sweep {
            next_check: DELIVERY_RETRY,
            ..Sweep::default()
        };
        if self.settings_daemon.is_some() {
            sweep.settings.load_devices(book)?;
        }
        let mut handled = BTreeSet::new();
        for (in_cut, entry) in initial
            .iter()
            .map(|entry| (true, entry))
            .chain(updated.iter().map(|entry| (false, entry)))
        {
            if lease.cancelled.is_cancelled() {
                return Err("fleet changed".into());
            }
            if let Some(bytes) = &entry.bytes {
                let hash = fingerprint(bytes);
                if !handled.insert((entry.key.as_str(), hash.clone())) {
                    continue;
                }
                if !in_cut {
                    // A new setting slot value replaces the initial snapshot's
                    // value, even if the replacement fails the pre-filter.
                    sweep.settings.heads.remove(&entry.key);
                }
                self.scan_one(lease, guards, book, now, entry, &hash, &mut sweep, in_cut)?;
            } else if !in_cut {
                sweep.settings.heads.remove(&entry.key);
            }
        }
        Ok(sweep)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_one(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        book: &FleetKeyBook,
        now: u64,
        entry: &BucketEntry,
        hash: &str,
        sweep: &mut Sweep,
        in_cut: bool,
    ) -> Result<(), String> {
        let Some(bytes) = &entry.bytes else {
            return Ok(());
        };
        let (decision, payload) = prefilter(
            bytes,
            Context {
                expected_kinds: PERMISSIONS,
                fleet_id: &lease.id,
                machine_id: &self.machine,
                now_ms: now,
                keys: book,
                first_apply: false,
            },
        );
        let (record, outcome, dropped) = match decision {
            Decision::Deliver(record) => (Some(record), "deliver", false),
            Decision::Hold(reason) => (decode_record(bytes), reason.code(), false),
            Decision::Ignore(Refusal::NotAddressed) => {
                (decode_record(bytes), "not_addressed", false)
            }
            Decision::Ignore(reason) => (None, reason.code(), false),
            Decision::Drop(reason) => (None, reason.code(), true),
        };
        let meta = record.as_ref().and_then(Meta::from_record);
        let wrong_slot = record
            .as_ref()
            .is_some_and(|record| bucket_key(record).ok().as_ref() != Some(&entry.key));
        let canonical = record
            .as_ref()
            .and_then(|record| record.canonical_bytes().ok());
        let digest = canonical.as_ref().map(|bytes| fingerprint(bytes));
        let changed = self
            .store
            .fleet_seen(
                &lease.id,
                SeenFleetContainer {
                    hash,
                    key: &entry.key,
                    outcome: if wrong_slot { "wrong_slot" } else { outcome },
                    record: meta
                        .as_ref()
                        .zip(canonical.as_deref())
                        .zip(digest.as_deref())
                        .map(|((meta, canonical), digest)| {
                            (meta.id, digest, meta.issuer, canonical)
                        }),
                },
            )
            .map_err(|error| error.to_string())?;
        if changed && (dropped || wrong_slot) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        sweep.changed |= changed;
        let (Some(meta), Some(digest), Some(record)) = (meta, digest, record.as_ref()) else {
            return Ok(());
        };
        if wrong_slot {
            return Ok(());
        }
        if outcome == "issued_in_future" {
            let delay = meta
                .issued_at_ms
                .saturating_sub(now)
                .saturating_sub(super::protocol::CLOCK_SKEW_MS);
            sweep.next_check = sweep.next_check.min(Duration::from_millis(delay.max(1)));
        }
        if meta.kind == SETTING && meta.issuer == settings::GUARD {
            if outcome == "deliver" {
                let payload = payload.ok_or("verified fleet setting has no payload")?;
                sweep.settings.heads.insert(
                    entry.key.clone(),
                    SettingDelivery {
                        id: meta.id.into(),
                        digest,
                        hash: hash.into(),
                        record: canonical.expect("verified record has canonical bytes"),
                        wire: settings::detach_verified(bytes, &payload)?,
                    },
                );
            }
            return Ok(());
        }
        let held = matches!(outcome, "signer_unknown" | "issued_in_future");
        if held && meta.kind == REVOKE {
            sweep.held_revoke = true;
        }
        if in_cut && held && meta.kind == SETTING {
            sweep.blocked.insert(meta.issuer.to_owned());
        }
        if outcome != "deliver" {
            return Ok(());
        }
        let guard = guards.get(meta.issuer);
        let answered = if let (Some(guard), Some(answer)) = (
            guard,
            self.store
                .fleet_answer(&lease.id, meta.id, &digest)
                .map_err(|error| error.to_string())?,
        ) {
            answer.incarnation == guard.token()
                && matches!(Record::decode(&answer.answer), Ok(Record::Result(result)) if result.state != State::Waiting)
        } else {
            false
        };
        if !answered && in_cut && matches!(meta.kind, REVOKE | SETTING) {
            sweep.blocked.insert(meta.issuer.to_owned());
        }
        if let Some(guard) =
            guard.filter(|guard| guard.ready && guard.kinds.contains(&record.kind()))
        {
            if !answered
                || !self
                    .store
                    .fleet_was_delivered(&lease.id, hash, &guard.token())
                    .map_err(|error| error.to_string())?
            {
                sweep.deliveries.push(Delivery {
                    hash: hash.into(),
                    guard: guard.clone(),
                    bytes: bytes.clone(),
                    record: canonical.expect("verified record has canonical bytes"),
                });
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Sweep {
    pub held_revoke: bool,
    pub blocked: BTreeSet<String>,
    pub deliveries: Vec<Delivery>,
    pub settings: SettingsSweep,
    next_check: Duration,
    changed: bool,
}

pub(super) struct Delivery {
    pub hash: String,
    guard: Guard,
    bytes: Vec<u8>,
    record: Vec<u8>,
}

pub(super) struct InFlight {
    generation: u64,
    guard: Guard,
    record: Vec<u8>,
}

struct Receipt<'a>(&'a FleetCarrier);
impl Drop for Receipt<'_> {
    fn drop(&mut self) {
        self.0
            .delivering
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }
}
