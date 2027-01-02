use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{fingerprint, Record};
use futures_util::{FutureExt as _, StreamExt as _};
use serde_json::json;
use tokio::{task::JoinSet, time::Instant};
use tokio_util::sync::CancellationToken;

use super::{
    catch_up::{Footing, LinesWatch},
    inventory::{Delivery, Inventory, Sweep, DELIVERY_RETRY},
    kept_settings::SettingSlot,
    protocol::{key_held_by_guards, Meta},
    settings::{DeliveryError, SettingsAttempt, SettingsSweep},
    Bucket, BucketEntry, FleetCarrier, FleetLease, Guard, GuardError, Guards, HubLink,
};
use crate::{
    blocking::run_blocking,
    store::{DebtQuestion, DebtQuestions},
};

type InventoryCut = (u64, Arc<Mutex<Inventory>>);

/// The vault doesn't announce that this computer is in another fleet, so it's
/// asked again and again. The pause starts at the first value and doubles up to
/// the second one. A change of the pairings, of the main computer or of its
/// member list starts it anew, because the fleet can change with them.
const FLEET_REFRESH: Duration = Duration::from_secs(5);
const FLEET_REFRESH_MAX: Duration = Duration::from_secs(300);
const IDENTITY_RETRY: Duration = Duration::from_secs(1);
const IDENTITY_RETRY_MAX: Duration = Duration::from_secs(60);
const REOPEN: Duration = Duration::from_secs(5);
/// The first pause after a guard didn't answer or refused. It doubles up to
/// [`DELIVERY_RETRY`].
const GUARD_RETRY: Duration = Duration::from_secs(5);
/// How many records a guard gets before the next look at what it needs, so a
/// revoke or deny that arrives during a long backlog is next.
const LANE_BATCH: usize = 16;
/// The least time between two passes asked for by reports or key changes.
const SWEEP_GAP: Duration = Duration::from_millis(100);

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
                    self.drive_kept_settings(),
                    self.drive_lines(),
                    self.watch_resync_waits(),
                    self.drive_returned_card(),
                    self.watch_reading(),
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

    /// Read the fleet with the pauses of [`FLEET_REFRESH`], and soon again after
    /// a read that failed.
    async fn refresh_identity(self: &Arc<Self>) {
        let mut pause = FLEET_REFRESH;
        let mut backoff = IDENTITY_RETRY;
        let mut next = Instant::now();
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(next) => {
                    if self.refresh_fleet().await {
                        backoff = IDENTITY_RETRY;
                        next = Instant::now() + pause;
                        pause = (pause * 2).min(FLEET_REFRESH_MAX);
                    } else {
                        next = Instant::now() + backoff;
                        backoff = (backoff * 2).min(IDENTITY_RETRY_MAX);
                    }
                }
                () = self.identity_wanted.notified() => {
                    pause = FLEET_REFRESH;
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
        run_blocking("fleet identity fence", move || {
            carrier.set_fleet_answer(current)
        })
        .await
        .unwrap_or(false)
    }

    /// A vault that can't answer hasn't said that this computer left its
    /// fleet, so only a successful read ends the current one. Returns whether
    /// the answer is in force; if not, it's read again soon.
    #[cfg(test)]
    pub(super) fn set_fleet(&self, current: Result<Option<String>, String>) -> bool {
        self.set_fleet_answer(current.map(|id| super::CurrentFleet {
            id,
            confirmed_account_id: None,
        }))
    }

    pub(super) fn set_fleet_answer(&self, answer: Result<super::CurrentFleet, String>) -> bool {
        let super::CurrentFleet {
            id: current,
            confirmed_account_id,
        } = match answer {
            Ok(current) => current,
            Err(error) => {
                tracing::debug!(target: "runtime", %error, "could not read the current fleet; keeping the last answer");
                return false;
            }
        };
        let mut fence = self.fence.lock().unwrap_or_else(|p| p.into_inner());
        let is_news = fence.answer.as_ref() != Some(&current);
        let old = self.active();
        let unchanged = old.as_ref().map(|old| &old.id) == current.as_ref();
        // Another group ends the old one before anything waits for the store,
        // so a slow or busy store can't keep its records going.
        if !unchanged {
            if let Some(old) = &old {
                old.cancelled.cancel();
                self.current.send_replace(None);
            }
        }
        // Check for a possible account move before naming a group or delivering its records.
        if !self.note_group(current.as_deref(), confirmed_account_id.as_deref()) {
            return false;
        }
        if is_news {
            if let Err(error) = self
                .store
                .permission_recovery_retire_other_books(current.as_deref())
            {
                log_fleet_reset(error);
                fence.answer = None;
                fence.book_generation = fence.book_generation.wrapping_add(1);
                if let Some(lease) = self.current.send_replace(None) {
                    lease.cancelled.cancel();
                }
                self.signal();
                return false;
            }
            fence.book_generation = fence.book_generation.wrapping_add(1);
        }
        fence.answer = Some(current.clone());
        if unchanged && old.is_some() {
            if is_news {
                self.signal();
            }
            return true;
        }
        let fenced = self.store.fleet_drop_others(current.as_deref());
        if let Err(error) = &fenced {
            log_fleet_reset(error);
        } else {
            fence.generation = fence.generation.wrapping_add(1);
            self.current.send_replace(current.map(|id| FleetLease {
                id,
                generation: fence.generation,
                cancelled: CancellationToken::new(),
            }));
        }
        if !unchanged {
            self.recut();
        }
        if !unchanged || is_news {
            self.signal();
        }
        fenced.is_ok()
    }

    /// Give the store the vault's account hint before publishing the group.
    fn note_group(&self, group: Option<&str>, account: Option<&str>) -> bool {
        let noted = self.store.vault_answered_group(group, account);
        if let Err(error) = &noted {
            tracing::warn!(target: "runtime", %error, "could not check whether shared permissions count here again; it's checked again soon");
        }
        noted.is_ok()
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
        let mut last = None;
        loop {
            // The store's revision also moves on this process's own writes, so
            // most wake-ups find the same keys and end here.
            let carrier = self.clone();
            let known = last.take();
            let refreshed = run_blocking("refresh fleet keys", move || {
                let Ok(book) = carrier.book() else {
                    return (known, false);
                };
                if known.as_ref() == Some(&book) {
                    return (known, false);
                }
                if let Some(lease) = carrier.active() {
                    let mut results = carrier.results.lock().unwrap_or_else(|p| p.into_inner());
                    if results.fleet == lease.id {
                        results.recheck(&lease, &book);
                    }
                }
                (Some(book), true)
            })
            .await;
            if let Ok((book, changed)) = refreshed {
                last = book;
                if changed {
                    self.signal();
                    self.want_records();
                    self.lines_wanted.notify_one();
                }
            }
            tokio::select! {
                _ = pairing.changed() => self.identity_wanted.notify_one(),
                _ = hub.changed() => self.identity_wanted.notify_one(),
                _ = members.changed() => self.identity_wanted.notify_one(),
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
        let mut requested = self.cut_requested.subscribe();
        let mut guards = self.guards.clone();
        let mut standing = self.store.management_signals.subscribe_shared_permissions();
        let mut cuts = 0;
        let inventory = Arc::<Mutex<Inventory>>::default();
        let offline_told = Arc::<Mutex<OfflineTold>>::default();
        loop {
            requested.borrow_and_update();
            standing.borrow_and_update();
            let registrations = guards.borrow_and_update().clone();
            if let Some(lease) = self.active() {
                cuts += 1;
                // Taken before the cut: "caught up" may only name a question that
                // was there before the reading that answers it began.
                let resyncs = self
                    .resyncs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let resyncs = Arc::new(resyncs);
                let revision = requested.clone();
                let run = async {
                    let debt_questions = self.debt_questions(&lease).await.ok().flatten();
                    let link = self
                        .bucket
                        .as_ref()
                        .and_then(|bucket| bucket.link(&lease.id));
                    let footing = self.read_footing(link.clone()).await?;
                    let cut = if link.is_none() && footing.use_anyway() {
                        None
                    } else if let Some(bucket) = &self.bucket {
                        let cut = bucket.watch(&lease.id, Bucket::Records, "").await?;
                        if bucket.link(&lease.id) != link {
                            return Err("the hub connection changed before the cut".into());
                        }
                        self.records_read();
                        Some(cut)
                    } else {
                        return std::future::pending().await;
                    };
                    let inventory = (cuts, inventory.clone());
                    let start = CutStart {
                        footing,
                        resyncs,
                        offline_told: offline_told.clone(),
                        debt_questions: Arc::new(debt_questions.unwrap_or_default()),
                        revision,
                    };
                    self.record_cut(&lease, &registrations, cut, inventory, start)
                        .await
                };
                tokio::select! {
                    biased;
                    _ = requested.changed() => continue,
                    _ = guards.changed() => continue,
                    _ = standing.changed() => continue,
                    () = lease.cancelled.cancelled() => continue,
                    result = run => match result {
                        Ok(()) => continue,
                        Err(error) => {
                            log_records_watch_end(&error);
                            self.records_unread(&error);
                        }
                    },
                }
            }
            tokio::select! { _ = requested.changed() => {}, _ = guards.changed() => {}, _ = standing.changed() => {}, () = tokio::time::sleep(REOPEN) => {} }
        }
    }

    async fn drive_results(self: &Arc<Self>) {
        let Some(bucket) = &self.bucket else { return };
        let mut requested = self.cut_requested.subscribe();
        loop {
            requested.borrow_and_update();
            if let Some(lease) = self.active() {
                let run = async {
                    let link = bucket.link(&lease.id);
                    let mut cut = bucket.watch(&lease.id, Bucket::Results, "").await?;
                    if bucket.link(&lease.id) != link {
                        return Err("the hub connection changed before the cut".into());
                    }
                    let lines = LinesWatch::new(self, link, &mut cut.entries);
                    self.observe_results(&lease, cut.entries).await?;
                    let mut changes = cut.changes;
                    while let Some(entry) = changes.next().await {
                        let mut batch = vec![entry?];
                        let end = loop {
                            match changes.next().now_or_never() {
                                Some(Some(Ok(entry))) => batch.push(entry),
                                Some(Some(Err(error))) => break Some(Err(error)),
                                Some(None) => break Some(Ok(())),
                                None => break None,
                            }
                        };
                        lines.follow(&mut batch);
                        if !batch.is_empty() {
                            self.observe_results(&lease, batch).await?;
                        }
                        if let Some(end) = end {
                            return end;
                        }
                    }
                    Ok::<_, String>(())
                };
                tokio::select! {
                    biased;
                    _ = requested.changed() => continue,
                    () = lease.cancelled.cancelled() => continue,
                    result = run => if let Err(error) = result { log_results_watch_end(&error); },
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
            if carrier
                .guards
                .borrow()
                .values()
                .any(|guard| guard.ready && guard.takes_shown)
            {
                carrier.want_records();
            }
            Ok(())
        })
        .await
        .map_err(|error| error.to_string())??;
        Ok(())
    }

    /// Follow the record bucket from one cut until its watch ends, handing
    /// each guard its records. Guards and the daemon work on their own, so a
    /// guard that hangs holds up neither the others nor the reading of the hub.
    /// Returns without an error if a fresh cut has to begin at once.
    async fn record_cut(
        self: &Arc<Self>,
        lease: &FleetLease,
        guards: &Guards,
        cut: Option<super::BucketCut>,
        inventory: InventoryCut,
        start: CutStart,
    ) -> Result<(), String> {
        let CutStart {
            mut footing,
            resyncs,
            offline_told,
            debt_questions,
            revision,
        } = start;
        let hub_keys = cut.as_ref().map(|cut| {
            HubKeys::new(
                self,
                &lease.id,
                footing.link.clone(),
                inventory.0,
                &cut.entries,
            )
        });
        let (through, mut loaded, mut changes) = match cut {
            Some(cut) => (Some(cut.through), Some(cut.entries), cut.changes),
            None => (
                None,
                None,
                Box::pin(futures_util::stream::pending()) as futures_util::stream::BoxStream<'_, _>,
            ),
        };
        let offline = through.is_none();
        let replay = if !offline && footing.link.is_some() {
            guards
                .values()
                .filter(|guard| {
                    debt_questions
                        .get(&guard.module)
                        .and_then(Option::as_ref)
                        .is_some_and(|question| question.matches(&guard.debt_guard()))
                })
                .map(|guard| guard.module.clone())
                .collect::<BTreeSet<_>>()
        } else {
            BTreeSet::new()
        };
        let mut updates = Vec::new();
        let mut lanes = BTreeMap::<String, GuardLane>::new();
        let mut showing = BTreeSet::new();
        let mut settings = SettingsLane::default();
        let mut work = JoinSet::<Result<Done, String>>::new();
        let mut wanted = self.records_wanted.subscribe();
        loop {
            wanted.borrow_and_update();
            let debts = self.ordinary_catch_up_debts(lease).await;
            let allows_ordinary = |guard: &Guard| {
                debts
                    .as_ref()
                    .is_some_and(|debts| !debts.contains(&guard.module))
            };
            // An error queued behind the cut invalidates its barrier.
            while let Some(next) = changes.next().now_or_never() {
                updates.push(
                    hub_keys
                        .as_ref()
                        .expect("only a hub cut has changes")
                        .follow(next)?,
                );
            }
            // "Caught up" is sent only after a guard has answered all of the cut,
            // so this is the end of the catching up after a return.
            if let Some(nonce) = footing
                .to_finish()
                .filter(|_| !offline && all_told(guards, &lanes))
            {
                if !self
                    .finish_catching_up(
                        lease,
                        guards,
                        nonce,
                        &debt_questions,
                        &revision,
                        footing.link.clone(),
                    )
                    .await?
                {
                    return Ok(());
                }
                footing.finished();
                self.returned_card.changed.notify_one();
                self.lines_wanted.notify_one();
            }
            let swept_at = Instant::now();
            let sweep = self
                .sweep_records(
                    lease,
                    guards,
                    (&inventory, &replay),
                    (loaded.take(), std::mem::take(&mut updates)),
                    settings.busy || lanes.values().any(|lane| lane.busy),
                    if offline {
                        SweepMode::Offline
                    } else if footing.nonce().is_some() && !footing.use_anyway() {
                        SweepMode::ReturnCut
                    } else {
                        SweepMode::Cut
                    },
                )
                .await?;
            let link = if offline || !replay.is_empty() {
                self.bucket
                    .as_ref()
                    .and_then(|bucket| bucket.link(&lease.id))
            } else {
                footing.link.clone()
            };
            let now = self.read_footing(link).await?;
            if sweep.changed {
                self.signal();
            }
            // A watch can end during the pass. Check it again before telling
            // a guard that this cut is safe to act on.
            if let Some(next) = changes.next().now_or_never() {
                updates.push(
                    hub_keys
                        .as_ref()
                        .expect("only a hub cut has changes")
                        .follow(next)?,
                );
                continue;
            }
            if !footing.carries(&now)
                || (offline && (now.link.is_some() || !now.use_anyway()))
                || (!replay.is_empty() && footing.link != now.link)
            {
                return Ok(());
            }
            let removals = hub_keys
                .as_ref()
                .filter(|_| footing.nonce().is_some())
                .map(HubKeys::kept_removals);
            if removals == Some(KeptRemovals::Late) {
                // A guard has to answer only what the first reading had, and these
                // removals have to be answered as well.
                return Ok(());
            }
            self.note_unread_removals(sweep.unread_removal.as_deref());
            let mut wake = Instant::now() + sweep.next_check;
            if let Some(next) = now.next_check() {
                wake = wake.min(swept_at + next);
            }
            // The receivers would let permissions count again that the unread change ends.
            let tells_caught_up = sweep.unread_removal.is_none()
                && footing.allows_caught_up(&now)
                && removals.is_none_or(|removals| removals == KeptRemovals::InReading);
            let mut offered = by_guard(sweep.deliveries);
            let mut for_others = by_guard(sweep.for_others);
            let mut shown = sweep.shown;
            let shown_pass = CancellationToken::new();
            for guard in guards.values().filter(|guard| guard.ready) {
                let lane = lanes.entry(guard.module.clone()).or_default();
                if lane.busy {
                    continue;
                }
                if let Some(until) = lane.pause.until() {
                    wake = wake.min(until);
                    continue;
                }
                let offered = offered.remove(&guard.module).unwrap_or_default();
                let awaiting_replay = offered
                    .iter()
                    .any(|record| record.replay && !lane.freshly_delivered.contains(&record.hash));
                let mut batch = lane.next_batch(offered);
                if offline && batch.is_empty() {
                    batch = lane.next_batch(for_others.remove(&guard.module).unwrap_or_default());
                }
                let (carrier, lease) = (self.clone(), lease.clone());
                let offline_key = offline.then(|| OfflineKey::new(guard, &resyncs));
                let debt_question = debt_questions
                    .get(&guard.module)
                    .and_then(Option::as_ref)
                    .filter(|_| {
                        replay.contains(&guard.module)
                            && debts
                                .as_ref()
                                .is_some_and(|debts| debts.contains(&guard.module))
                            && footing.allows_recovery_caught_up(&now)
                    });
                if batch.is_empty()
                    && !awaiting_replay
                    && tells_caught_up
                    && (allows_ordinary(guard) || debt_question.is_some())
                    && !lane.caught_up
                    && !sweep.blocked.contains(&guard.module)
                    && offline_key.as_ref().is_none_or(|key| {
                        let mut told = offline_told.lock().unwrap_or_else(|p| p.into_inner());
                        told.for_nonce(footing.nonce().expect("offline needs this return"));
                        !told.guards.contains(key)
                    })
                {
                    if let Some(until) = lane.caught_up_pause.until() {
                        wake = wake.min(until);
                        continue;
                    }
                    lane.busy = true;
                    let start = CutStart {
                        footing: footing.clone(),
                        resyncs: resyncs.clone(),
                        offline_told: offline_told.clone(),
                        debt_questions: debt_questions.clone(),
                        revision: revision.clone(),
                    };
                    let tell = carrier.tell_caught_up(
                        lease,
                        guard.clone(),
                        through,
                        start,
                        debt_question.cloned(),
                    );
                    if offline {
                        // A new guard or a question can start another pass while this call is in
                        // flight. Keep its result so that pass does not send the answer twice.
                        let sent = tokio::spawn(tell);
                        work.spawn(async move { sent.await.map_err(|error| error.to_string())? });
                    } else {
                        work.spawn(tell);
                    }
                    continue;
                }
                if batch.is_empty() {
                    // Everything that counts here has gone out.
                    batch = lane.next_batch(for_others.remove(&guard.module).unwrap_or_default());
                }
                if !batch.is_empty() {
                    lane.busy = true;
                    work.spawn(carrier.deliver_batch(lease, guard.module.clone(), batch));
                    continue;
                }
                if offline || now.standing.outside || showing.contains(&guard.module) {
                    continue;
                }
                let Some(batch) = shown.remove(&guard.module) else {
                    continue;
                };
                let pause = batch
                    .lane
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .pause_until;
                if let Some(until) = pause.filter(|until| *until > Instant::now()) {
                    wake = wake.min(until);
                    continue;
                }
                let guard = guard.clone();
                let link = now.link.clone();
                let pass = shown_pass.clone();
                showing.insert(guard.module.clone());
                work.spawn(async move {
                    carrier.show_batch(&lease, &guard, link, batch, pass).await;
                    Ok(Done::Shown(guard.module))
                });
            }
            if self.settings_available() {
                if let Some(attempt) = settings.start(&sweep.settings) {
                    let (carrier, lease) = (self.clone(), lease.clone());
                    work.spawn(async move {
                        let result = carrier.deliver_settings(&lease, sweep.settings).await;
                        Ok(Done::Settings(attempt, result))
                    });
                }
                wake = settings.deadline().map_or(wake, |at| wake.min(at));
            }
            tokio::select! {
                biased;
                next = changes.next() => updates.push(hub_keys.as_ref().expect("only a hub cut has changes").follow(next)?),
                Some(done) = work.join_next() => {
                    match done.map_err(|error| error.to_string())?? {
                        Done::Delivered { module, attempted, freshly_delivered, answered } => {
                            let lane = lanes.entry(module).or_default();
                            let now = Instant::now();
                            lane.attempts.extend(attempted.into_iter().map(|hash| (hash, now)));
                            lane.freshly_delivered.extend(freshly_delivered);
                            lane.finish(answered);
                            self.signal();
                        }
                        Done::CaughtUp { module, sent } => {
                            let owes_replay = replay.contains(&module);
                            let lane = lanes.entry(module).or_default();
                            match sent {
                                Some(sent) => lane.finish_caught_up(&sent),
                                None => {
                                    lane.busy = false;
                                    if owes_replay {
                                        lane.caught_up_pause.lengthen();
                                    }
                                }
                            }
                        }
                        Done::Settings(attempt, result) => settings.finish(attempt, result),
                        Done::Shown(module) => { showing.remove(&module); }
                    }
                }
                _ = wanted.changed() => {
                    shown_pass.cancel();
                    // A guard that restarts reports on every record at once.
                    tokio::time::sleep_until(swept_at + SWEEP_GAP).await;
                }
                () = tokio::time::sleep_until(wake) => {},
            }
            // Recheck the unsent copies after any change. A call already sent
            // can still finish so its successful reply isn't lost.
            shown_pass.cancel();
        }
    }

    async fn sweep_records(
        self: &Arc<Self>,
        lease: &FleetLease,
        guards: &Guards,
        ((cut, inventory), replay): (&InventoryCut, &BTreeSet<String>),
        (loaded, updates): (Option<Vec<BucketEntry>>, Vec<BucketEntry>),
        delivering: bool,
        mode: SweepMode,
    ) -> Result<Sweep, String> {
        let carrier = self.clone();
        let lease = lease.clone();
        let guards = guards.clone();
        let cut = *cut;
        let inventory = inventory.clone();
        let replay = replay.clone();
        run_blocking("check fleet records", move || {
            let book = carrier.book()?;
            let mut inventory = inventory.lock().unwrap_or_else(|p| p.into_inner());
            if !inventory.claim(cut) {
                return Err("a newer cut replaced this one".into());
            }
            if !matches!(mode, SweepMode::Offline) {
                let recheck = loaded.is_some()
                    || inventory.settings_retry
                    || inventory.settings_need_recheck(&book, fed_core::time::now_ms());
                let current = (recheck && loaded.is_none())
                    .then(|| inventory.live_settings()).into_iter().flatten();
                let entries = loaded.iter().flatten().chain(&updates).filter_map(|entry| {
                    entry.key.starts_with("setting.").then_some(())?;
                    Some((entry.key.as_str(), entry.bytes.as_deref()?))
                });
                let remembered = carrier.remember_settings(&lease, &book, recheck, current.chain(entries));
                inventory.settings_retry = remembered.is_err();
                match remembered {
                    Ok(()) => carrier.settings_checked(cut),
                    Err(error) => tracing::debug!(target: "runtime", %error, "could not keep shared settings from the hub"),
                }
            }
            if let Some(entries) = loaded {
                inventory.load(&lease, entries);
            }
            if matches!(mode, SweepMode::Offline) {
                let mut entries = Vec::new();
                for (key, digest, _) in carrier
                    .store
                    .fleet_removals(&lease.id)
                    .map_err(|error| error.to_string())?
                {
                    let bytes = carrier
                        .store
                        .fleet_removal_container(&lease.id, &key, &digest)
                        .map_err(|error| error.to_string())?
                        .ok_or("a kept removal was not found")?;
                    entries.push(BucketEntry {
                        key,
                        revision: 0,
                        bytes: Some(bytes),
                    });
                }
                inventory.resume_without_hub(&lease, entries);
            }
            for entry in updates {
                inventory.apply(entry);
            }
            inventory.set_delivering(delivering);
            let sweep =
                carrier.sweep_with_replay(&lease, &guards, &mut inventory, book, &replay)?;
            if matches!(mode, SweepMode::ReturnCut) {
                *carrier
                    .returned_card
                    .cut_grants
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some((cut, inventory.return_grants()));
            }
            Ok(sweep)
        })
        .await
        .map_err(|error| error.to_string())?
    }

    /// Hand one guard some of its records, stopping at the first one it
    /// doesn't answer.
    async fn deliver_batch(
        self: Arc<Self>,
        lease: FleetLease,
        module: String,
        batch: Vec<Delivery>,
    ) -> Result<Done, String> {
        let mut attempted = Vec::new();
        let mut freshly_delivered = Vec::new();
        let mut answered = true;
        for delivery in batch {
            // Without a receipt, a report about the record is refused.
            let _receipt = (!delivery.for_others).then(|| self.begin_delivery(&lease, &delivery));
            let params = json!({"container_b64url":URL_SAFE_NO_PAD.encode(&delivery.bytes)});
            match self
                .caller
                .call(&delivery.guard, "fleet.record_deliver", params)
                .await
            {
                Ok(_) => {
                    self.stamp_delivery(&lease, &delivery).await?;
                    if delivery.replay {
                        freshly_delivered.push(delivery.hash.clone());
                    }
                }
                Err(error) => {
                    tracing::warn!(target: "runtime", issuer = %module, %error, "a shared permission wasn't taken in; it's sent again later");
                    if delivery.replay || matches!(error, GuardError::Unanswered(_)) {
                        answered = false;
                        break;
                    }
                }
            }
            attempted.push(delivery.hash);
        }
        Ok(Done::Delivered {
            module,
            attempted,
            freshly_delivered,
            answered,
        })
    }

    async fn tell_caught_up(
        self: Arc<Self>,
        lease: FleetLease,
        guard: Guard,
        through: Option<u64>,
        start: CutStart,
        debt_question: Option<DebtQuestion>,
    ) -> Result<Done, String> {
        let offline = through.is_none();
        let standing = self.store.management_signals.subscribe_shared_permissions();
        if through.is_some() {
            // A watch can wait silently for a lost bucket to return.
            // Require a live read before telling a guard its records are caught up.
            let bucket = self.bucket.as_ref().ok_or("hub unavailable")?;
            bucket.get(&lease.id, Bucket::Records, "revoke").await?;
        }
        // That read took time, and this computer can have been removed from its
        // account, or its hub can have changed, since the check before it.
        let link = self
            .bucket
            .as_ref()
            .and_then(|bucket| bucket.link(&lease.id));
        let now = self.read_footing(link).await?;
        let key = OfflineKey::new(&guard, &start.resyncs);
        if now.link != start.footing.link
            || !start.footing.allows_caught_up(&now)
            || (debt_question.is_some()
                && (offline || !start.footing.allows_recovery_caught_up(&now)))
            || (offline
                && (!self.is_current(&lease)
                    || !now.use_anyway()
                    || !self.is_question_current(&guard, &key)))
        {
            return Ok(Done::CaughtUp {
                module: guard.module,
                sent: None,
            });
        }
        // The guard may adopt a new fleet while this call is in flight; naming
        // the cut's fleet lets it ignore a caught-up that belongs to the old one.
        let mut params = json!({"through":through.unwrap_or(0), "fleet_id":lease.id});
        let name = debt_question
            .as_ref()
            .map(|question| &question.name)
            .or(key.request.as_ref());
        if let Some(name) = name {
            params["request"] = json!(name);
        }
        let answer = name.and_then(|name| {
            start
                .resyncs
                .get(&guard.module)
                .filter(|entry| entry.token == key.token && entry.request.as_ref() == Some(name))
        });
        let offline_nonce = now.nonce().filter(|_| offline).map(str::to_owned);
        let module = guard.module.clone();
        let caller = self.caller.clone();
        let target = guard.clone();
        let send = async move {
            caller
                .call(&target, "fleet.records_caught_up", params)
                .await
        };
        let carrier = self.clone();
        let cut_lease = lease.clone();
        let offline_told = start.offline_told.clone();
        let (nonce, question) = (offline_nonce.clone(), key.clone());
        let waker = std::future::poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;
        let revision = start.revision.clone();
        let candidate = debt_question.clone();
        let completion_guard = guard.clone();
        let target = guard.clone();
        let link = now.link.clone();
        let send = run_blocking("start fleet catch-up reply", move || {
            let fence = carrier.fence.lock().ok()?;
            let live = candidate.as_ref().map(|_| carrier.guards.borrow());
            let current = if let Some(candidate) = &candidate {
                link.is_some()
                    && carrier.bucket.as_ref()?.link(&cut_lease.id) == link
                    && !revision.has_changed().unwrap_or(true)
                    && live.as_ref()?.get(&target.module) == Some(&target)
                    && carrier
                        .checked_debt_questions(&fence, &cut_lease)
                        .ok()
                        .flatten()?
                        .get(&target.module)
                        .and_then(Option::as_ref)
                        == Some(candidate)
            } else {
                !carrier
                    .checked_ordinary_catch_up_debts(&fence, &cut_lease)?
                    .contains(&target.module)
            };
            if !current
                || standing.has_changed().unwrap_or(true)
                || (offline && !carrier.is_question_current(&guard, &question))
            {
                return None;
            }
            if let Some(nonce) = nonce {
                let mut told = offline_told.lock().unwrap_or_else(|p| p.into_inner());
                if told.nonce != nonce || !told.guards.insert(question) {
                    return None;
                }
            }
            // A hold or release can commit while a queued reply waits for its
            // live bucket read. Start the call under the same fence as the
            // last durable check, without holding the fence for its reply.
            let mut send = Box::pin(send);
            let first = send.as_mut().poll(&mut Context::from_waker(&waker));
            Some((send, first, standing))
        })
        .await
        .unwrap_or(None);
        let Some((send, first, mut standing)) = send else {
            return Ok(Done::CaughtUp { module, sent: None });
        };
        let mut sent = match first {
            Poll::Ready(result) => Some(result),
            Poll::Pending => tokio::select! {
                biased;
                _ = standing.changed() => None,
                () = lease.cancelled.cancelled() => None,
                result = send => Some(result),
            },
        };
        if let (Some(answer), Some(Ok(_))) = (answer, &sent) {
            self.resync_answered(&completion_guard, answer);
        }
        if let Some(candidate) = debt_question.filter(|_| matches!(sent, Some(Ok(_)))) {
            let lease = lease.clone();
            let module = module.clone();
            let revision = start.revision;
            let carrier = self.clone();
            let settled = run_blocking("settle fleet catch-up debt", move || {
                let fence = carrier.fence.lock().map_err(|error| error.to_string())?;
                let live = carrier.guards.borrow();
                if carrier
                    .bucket
                    .as_ref()
                    .and_then(|bucket| bucket.link(&lease.id))
                    != now.link
                    || standing.has_changed().unwrap_or(true)
                    || revision.has_changed().unwrap_or(true)
                    || live.get(&module) != Some(&completion_guard)
                    || !carrier.is_current(&lease)
                    || fence.answer.as_ref().and_then(Option::as_deref) != Some(&lease.id)
                {
                    return Ok(false);
                }
                if carrier.recovery_mode == super::RecoveryMode::Reader {
                    // A reader may answer a fresh question for an already settled
                    // debt, but must not settle an open debt.
                    return Ok(carrier
                        .checked_debt_questions(&fence, &lease)?
                        .and_then(|mut questions| questions.remove(&module).flatten())
                        .as_ref()
                        == Some(&candidate));
                }
                carrier
                    .store
                    .permission_recovery_settle_debt(&lease.id, &module, &candidate)
                    .map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| error.to_string())??;
            if !settled {
                sent = None;
            }
        }
        if let Some(nonce) = offline_nonce {
            let mut told = start.offline_told.lock().unwrap_or_else(|p| p.into_inner());
            if told.nonce == nonce && sent.as_ref().is_none_or(Result::is_err) {
                told.guards.remove(&key);
            }
            self.want_records();
        }
        if let Some(Err(error)) = &sent {
            tracing::warn!(target: "runtime", issuer = %module, %error, "a receiver of shared permissions didn't answer that it has them all");
        }
        Ok(Done::CaughtUp {
            module,
            sent: sent.map(|sent| sent.map(drop)),
        })
    }

    async fn debt_questions(
        self: &Arc<Self>,
        lease: &FleetLease,
    ) -> Result<Option<DebtQuestions>, String> {
        let (carrier, lease) = (self.clone(), lease.clone());
        run_blocking("load recovery questions before fleet cut", move || {
            let fence = carrier.fence.lock().map_err(|error| error.to_string())?;
            carrier.checked_debt_questions(&fence, &lease)
        })
        .await
        .map_err(|error| error.to_string())?
    }

    fn checked_debt_questions(
        &self,
        fence: &super::Fence,
        lease: &FleetLease,
    ) -> Result<Option<DebtQuestions>, String> {
        if fence.answer.as_ref().and_then(Option::as_deref) != Some(&lease.id)
            || !self.is_current(lease)
        {
            return Ok(None);
        }
        self.store
            .permission_recovery_debt_questions(
                &lease.id,
                self.recovery_mode == super::RecoveryMode::Active,
            )
            .map_err(|error| error.to_string())
    }

    async fn ordinary_catch_up_debts(
        self: &Arc<Self>,
        lease: &FleetLease,
    ) -> Option<BTreeSet<String>> {
        let carrier = self.clone();
        let lease = lease.clone();
        run_blocking("check recovery debts for ordinary catch-up", move || {
            let fence = carrier.fence.lock().ok()?;
            carrier.checked_ordinary_catch_up_debts(&fence, &lease)
        })
        .await
        .unwrap_or(None)
    }

    fn checked_ordinary_catch_up_debts(
        &self,
        fence: &super::Fence,
        lease: &FleetLease,
    ) -> Option<BTreeSet<String>> {
        let fleet = fence.answer.as_ref().and_then(|answer| answer.as_deref());
        if fleet != Some(lease.id.as_str()) || !self.is_current(lease) {
            return None;
        }
        self.store.ordinary_catch_up_debts(&lease.id).ok().flatten()
    }

    #[cfg(test)]
    pub(super) async fn try_caught_up_for_test(self: &Arc<Self>, through: Option<u64>) -> bool {
        let lease = self.active().unwrap();
        let guard = self.guards.borrow().values().next().unwrap().clone();
        let resyncs = Arc::new(self.resyncs.lock().unwrap().clone());
        let link = self
            .bucket
            .as_ref()
            .and_then(|bucket| bucket.link(&lease.id));
        let start = CutStart {
            footing: self.read_footing(link).await.unwrap(),
            resyncs,
            offline_told: Arc::default(),
            debt_questions: Arc::default(),
            revision: self.cut_requested.subscribe(),
        };
        if let Some(nonce) = start.footing.nonce() {
            start.offline_told.lock().unwrap().for_nonce(nonce);
        }
        matches!(
            self.clone()
                .tell_caught_up(lease, guard, through, start, None)
                .await
                .unwrap(),
            Done::CaughtUp {
                sent: Some(Ok(())),
                ..
            }
        )
    }

    fn is_question_current(&self, guard: &Guard, key: &OfflineKey) -> bool {
        self.guards
            .borrow()
            .get(&guard.module)
            .is_some_and(|current| current == guard)
            && OfflineKey::new(
                guard,
                &self.resyncs.lock().unwrap_or_else(|p| p.into_inner()),
            ) == *key
    }

    async fn finish_catching_up(
        self: &Arc<Self>,
        lease: &FleetLease,
        guards: &Guards,
        nonce: String,
        questions: &DebtQuestions,
        revision: &tokio::sync::watch::Receiver<u64>,
        link: Option<HubLink>,
    ) -> Result<bool, String> {
        let (carrier, lease, guards) = (self.clone(), lease.clone(), guards.clone());
        let (questions, revision) = (questions.clone(), revision.clone());
        run_blocking("end fleet catching up", move || {
            let fence = carrier.fence.lock().map_err(|error| error.to_string())?;
            let live = carrier.guards.borrow();
            let Some(debts) = carrier.checked_debt_questions(&fence, &lease)? else {
                return Ok(false);
            };
            if *live != guards
                || revision.has_changed().unwrap_or(true)
                || carrier
                    .bucket
                    .as_ref()
                    .and_then(|bucket| bucket.link(&lease.id))
                    != link
                || live.values().any(|guard| {
                    guard.ready && debts.get(&guard.module) != questions.get(&guard.module)
                })
            {
                return Ok(false);
            }
            carrier
                .store
                .finish_catching_up(&nonce)
                .map_err(|error| error.to_string())?;
            Ok(true)
        })
        .await
        .map_err(|error| error.to_string())?
    }

    pub(super) fn begin_delivery(
        self: &Arc<Self>,
        lease: &FleetLease,
        delivery: &Delivery,
    ) -> Receipt {
        // A guard can report from inside its delivery handler, before the
        // terminal reply allows us to persist the delivery receipt.
        let module = delivery.guard.module.clone();
        self.delivering
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                module.clone(),
                InFlight {
                    generation: lease.generation,
                    record: delivery.record.clone(),
                    guard: delivery.guard.clone(),
                },
            );
        Receipt(self.clone(), module)
    }

    pub(super) fn in_flight_record(
        &self,
        lease: &FleetLease,
        guard: &Guard,
        id: &str,
        digest: &str,
    ) -> Option<Vec<u8>> {
        let inflight = self.delivering.lock().unwrap_or_else(|p| p.into_inner());
        let flight = inflight.get(&guard.module)?;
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
}

fn by_guard(deliveries: Vec<Delivery>) -> BTreeMap<String, Vec<Delivery>> {
    let mut guards = BTreeMap::<String, Vec<Delivery>>::new();
    for delivery in deliveries {
        guards
            .entry(delivery.guard.module.clone())
            .or_default()
            .push(delivery);
    }
    guards
}

/// What was known before a cut began.
struct CutStart {
    footing: Footing,
    /// As in [`FleetCarrier::resyncs`].
    resyncs: Arc<BTreeMap<String, super::GuardResync>>,
    offline_told: Arc<Mutex<OfflineTold>>,
    debt_questions: Arc<DebtQuestions>,
    revision: tokio::sync::watch::Receiver<u64>,
}

enum SweepMode {
    Cut,
    ReturnCut,
    Offline,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct OfflineKey {
    module: String,
    token: String,
    request: Option<String>,
}

impl OfflineKey {
    fn new(guard: &Guard, resyncs: &BTreeMap<String, super::GuardResync>) -> Self {
        let token = guard.token();
        let request = resyncs
            .get(&guard.module)
            .filter(|entry| entry.token == token)
            .and_then(|entry| entry.request.clone());
        Self {
            module: guard.module.clone(),
            token,
            request,
        }
    }
}

#[derive(Default)]
struct OfflineTold {
    nonce: String,
    /// Each key is here from the start of the call until it fails or the return ends.
    guards: BTreeSet<OfflineKey>,
}

impl OfflineTold {
    fn for_nonce(&mut self, nonce: &str) {
        if self.nonce != nonce {
            self.nonce = nonce.into();
            self.guards.clear();
        }
    }
}

/// What one guard is doing. A guard that doesn't answer is left alone for a
/// while, longer each time.
#[derive(Default)]
struct GuardLane {
    busy: bool,
    caught_up: bool,
    /// When each record was last handed over. A guard that took a record
    /// without reporting on it gets it again after a while.
    attempts: BTreeMap<String, Instant>,
    /// Successful delivery replies in this pass, never inferred from reports.
    freshly_delivered: BTreeSet<String>,
    pause: Pause,
    /// Holds back only the next caught-up. A guard that refuses one is there, so
    /// a new record goes out at once.
    caught_up_pause: Pause,
}

/// Whether there is a ready guard, and every one has heard that it has all records.
fn all_told(guards: &Guards, lanes: &BTreeMap<String, GuardLane>) -> bool {
    let mut ready = guards.values().filter(|guard| guard.ready).peekable();
    ready.peek().is_some()
        && ready.all(|guard| lanes.get(&guard.module).is_some_and(|lane| lane.caught_up))
}

/// A wait that doubles with each failure in a row.
#[derive(Default)]
struct Pause(Option<(Instant, Duration)>);

impl Pause {
    fn until(&self) -> Option<Instant> {
        let (until, _) = self.0?;
        (Instant::now() < until).then_some(until)
    }

    fn end(&mut self) {
        self.0 = None;
    }

    fn lengthen(&mut self) {
        let delay = self
            .0
            .map_or(GUARD_RETRY, |(_, last)| (last * 2).min(DELIVERY_RETRY));
        self.0 = Some((Instant::now() + delay, delay));
    }
}

impl GuardLane {
    /// The records to hand over now. A lift that the guard already has goes
    /// again with a deny it names, or right after it, and not only when its
    /// next turn comes.
    fn next_batch(&self, mut offered: Vec<Delivery>) -> Vec<Delivery> {
        offered.retain(|delivery| {
            delivery.ordinarily_due || !self.freshly_delivered.contains(&delivery.hash)
        });
        let due: BTreeSet<_> = offered
            .iter()
            .filter(|delivery| {
                self.attempts
                    .get(&delivery.hash)
                    .is_none_or(|last| last.elapsed() >= DELIVERY_RETRY)
            })
            .map(|delivery| delivery.hash.clone())
            .collect();
        offered.retain(|delivery| {
            let last = self.attempts.get(&delivery.hash);
            due.contains(&delivery.hash)
                || delivery.lifted.iter().any(|deny| {
                    due.contains(deny) || self.attempts.get(deny).is_some_and(|at| Some(at) > last)
                })
        });
        offered.truncate(LANE_BATCH);
        offered
    }

    fn finish(&mut self, answered: bool) {
        self.busy = false;
        if answered {
            self.pause.end();
        } else {
            self.pause.lengthen();
        }
    }

    fn finish_caught_up(&mut self, sent: &Result<(), GuardError>) {
        self.finish(!matches!(sent, Err(GuardError::Unanswered(_))));
        self.caught_up = sent.is_ok();
        if matches!(sent, Err(GuardError::Refused(_))) {
            self.caught_up_pause.lengthen();
        } else {
            self.caught_up_pause.end();
        }
    }
}

#[derive(Default)]
struct SettingsLane {
    busy: bool,
    last: Option<SettingsAttempt>,
}

impl SettingsLane {
    /// Begin a delivery if one is due.
    fn start(&mut self, sweep: &SettingsSweep) -> Option<SettingsAttempt> {
        if self.busy || self.last.as_ref().is_some_and(|last| !last.due(sweep)) {
            return None;
        }
        self.busy = true;
        Some(SettingsAttempt::after(self.last.as_ref(), sweep))
    }

    fn finish(&mut self, mut attempt: SettingsAttempt, result: Result<(), DeliveryError>) {
        attempt.finished(&result, DELIVERY_RETRY);
        if let Err(error) = result {
            tracing::debug!(target: "runtime", ?error, "fleet settings delivery did not get a usable reply");
        }
        self.busy = false;
        self.last = Some(attempt);
    }

    fn deadline(&self) -> Option<Instant> {
        let last = self.last.as_ref().filter(|_| !self.busy)?;
        last.deadline()
    }
}

/// How a piece of work started by a cut ended. An error ends the cut.
enum Done {
    Delivered {
        module: String,
        attempted: Vec<String>,
        freshly_delivered: Vec<String>,
        answered: bool,
    },
    CaughtUp {
        module: String,
        /// `None` if it wasn't sent, because it no longer held.
        sent: Option<Result<(), GuardError>>,
    },
    Settings(SettingsAttempt, Result<(), DeliveryError>),
    Shown(String),
}

/// The keys the hub holds of records that guards could put back, for as long
/// as a cut is followed.
struct HubKeys<'a> {
    carrier: &'a FleetCarrier,
    fleet: &'a str,
    /// The keys that the cut's first reading had.
    first: BTreeSet<String>,
}

pub(super) struct HeldKeys {
    /// The link that the cut came over.
    pub link: Option<HubLink>,
    pub keys: BTreeSet<String>,
    /// The number of the cut.
    pub(super) cut: u64,
    pub(super) settings: BTreeMap<String, SettingSlot>,
    /// Save the settings from the bucket reading before trying to put any back.
    /// Guard delivery and catch-up do not wait for settings to be put back.
    pub(super) settings_checked: bool,
    /// The keys of the removals that this computer keeps and that belong on the hub.
    /// `None` until all of them were put there while this cut was followed.
    expected: Option<BTreeSet<String>>,
}

/// Where the removals are that this computer keeps, for one cut.
#[derive(Clone, Copy, Debug, PartialEq)]
enum KeptRemovals {
    /// The hub lacks one, or that isn't checked yet.
    Missing,
    /// All are on the hub, but one came after the cut's first reading.
    Late,
    InReading,
}

impl FleetCarrier {
    /// The number of the cut that is followed now.
    pub(super) fn followed_cut(&self) -> Option<u64> {
        let held = self.hub_keys.lock().unwrap_or_else(|p| p.into_inner());
        held.as_ref().map(|held| held.cut)
    }

    fn settings_checked(&self, cut: u64) {
        let mut held = self.hub_keys.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(held) = held
            .as_mut()
            .filter(|held| held.cut == cut && !held.settings_checked)
        {
            held.settings_checked = true;
            self.settings_republish.notify_one();
        }
    }

    /// Every removal with one of these keys was put on the hub. That counts only
    /// for the cut that was followed when it began: a later one can be of another
    /// hub.
    pub(super) fn expect_removals(&self, cut: u64, expected: BTreeSet<String>) {
        let mut held = self.hub_keys.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(held) = held.as_mut().filter(|held| held.cut == cut) {
            if held.expected.as_ref() != Some(&expected) {
                held.expected = Some(expected);
                self.want_records();
            }
        }
    }
}

impl<'a> HubKeys<'a> {
    fn new(
        carrier: &'a FleetCarrier,
        fleet: &'a str,
        link: Option<HubLink>,
        cut: u64,
        entries: &[BucketEntry],
    ) -> Self {
        let first: BTreeSet<_> = entries
            .iter()
            .filter(|entry| entry.bytes.is_some() && key_held_by_guards(&entry.key))
            .map(|entry| entry.key.clone())
            .collect();
        let mut settings = BTreeMap::new();
        for entry in entries
            .iter()
            .filter(|entry| entry.key.starts_with("setting."))
        {
            SettingSlot::follow(&mut settings, fleet, entry);
        }
        *carrier.hub_keys.lock().unwrap_or_else(|p| p.into_inner()) = Some(HeldKeys {
            link,
            keys: first.clone(),
            cut,
            expected: None,
            settings,
            settings_checked: false,
        });
        carrier.republish.notify_one();
        carrier.lines_wanted.notify_one();
        Self {
            carrier,
            fleet,
            first,
        }
    }

    fn kept_removals(&self) -> KeptRemovals {
        let held = self
            .carrier
            .hub_keys
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let on_hub = held.as_ref().and_then(|held| {
            let expected = held.expected.as_ref()?;
            expected.is_subset(&held.keys).then_some(expected)
        });
        match on_hub {
            None => KeptRemovals::Missing,
            Some(expected) if expected.is_subset(&self.first) => KeptRemovals::InReading,
            Some(_) => KeptRemovals::Late,
        }
    }

    fn follow(&self, next: Option<Result<BucketEntry, String>>) -> Result<BucketEntry, String> {
        let entry = next.ok_or("fleet records watch ended")??;
        let setting = entry.key.starts_with("setting.");
        if setting || key_held_by_guards(&entry.key) {
            let mut held = self
                .carrier
                .hub_keys
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let Some(held) = held.as_mut() else {
                return Ok(entry);
            };
            if setting {
                SettingSlot::follow(&mut held.settings, self.fleet, &entry);
                held.settings_checked = false;
            } else if entry.bytes.is_some() {
                held.keys.insert(entry.key.clone());
            } else {
                held.keys.remove(&entry.key);
                self.carrier.republish.notify_one();
            }
        }
        Ok(entry)
    }
}

impl Drop for HubKeys<'_> {
    fn drop(&mut self) {
        self.carrier
            .hub_keys
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }
}

fn log_fleet_reset(error: impl std::fmt::Display) {
    tracing::warn!(target: "runtime", %error, "could not clear the old fleet's rows");
}

fn log_records_watch_end(error: &str) {
    tracing::debug!(target: "runtime", %error, "fleet records watch lost its cut");
}

fn log_results_watch_end(error: &str) {
    tracing::debug!(target: "runtime", %error, "fleet results watch interrupted");
}

pub(super) struct InFlight {
    generation: u64,
    guard: Guard,
    record: Vec<u8>,
}

pub(super) struct Receipt(Arc<FleetCarrier>, String);

impl Drop for Receipt {
    fn drop(&mut self) {
        self.0
            .delivering
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.1);
    }
}
