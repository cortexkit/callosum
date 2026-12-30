//! The records the hub holds, each checked once.
//!
//! Checking a container verifies a signature, so a result is kept with the
//! container until the key book changes. A pass over the records then costs
//! two store reads, however often a guard or the hub asks for one.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::Ordering, Arc, Mutex},
    time::Duration,
};

use cortexkit_fleet_records::{
    bucket_key, fingerprint, Cancel, Computers, Context, Grant, Kind, Record, Refusal,
};
use subc_protocol::fleet_settings::FleetDeliverRecord;

use super::{
    keybook::FleetKeyBook,
    protocol::{
        decode_record, device_signer, is_known_kind, is_removal, key_takes_away, prefilter,
        unread_kind, Decision, Meta, CLOCK_SKEW_MS, PERMISSIONS,
    },
    settings::{self, SettingDelivery, SettingsSweep},
    shown, BucketEntry, FleetCarrier, FleetLease, Guard, Guards, SETTING,
};
use crate::store::{FleetRemoval, SeenFleetContainer};

/// How long an unanswered delivery waits before it is repeated.
pub(super) const DELIVERY_RETRY: Duration = Duration::from_secs(600);
/// How long after its delivery a replaced setting still has a status.
const REPLACED_SETTING_KEPT_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// What checking one container found.
struct Checked {
    outcome: &'static str,
    /// Neither delivered nor held: a broken container, or one in another
    /// record's place.
    rejected: bool,
    /// Counted in health as dropped.
    dropped: bool,
    /// The kind that a refused container names, if only its form is the reason.
    unread_kind: Option<String>,
    record: Option<CheckedRecord>,
    /// A verified daemon setting in the form the daemon takes.
    wire: Option<FleetDeliverRecord>,
    removal: Option<RemovalCheck>,
    /// A verified grant or revoke that names only other computers.
    for_others: bool,
    /// Such a record whose signer's key this computer doesn't know, or not yet.
    others_signer_unknown: bool,
    showable: Option<Grant>,
    cancels_grants: Vec<String>,
    /// When a container from the future is worth checking again.
    recheck_at_ms: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RemovalCheck {
    Held,
    Verified,
    Rejected,
}

struct CheckedRecord {
    id: String,
    digest: String,
    issuer: String,
    kind: Kind,
    kind_name: &'static str,
    canonical: Vec<u8>,
    signer_fingerprint: Option<String>,
}

struct Slot {
    bytes: Arc<[u8]>,
    hash: String,
    /// Kept removals and records remembered after a delete aren't live hub entries.
    on_hub: bool,
    /// Whether a guard must answer this record before it is caught up.
    in_cut: bool,
    checked: Option<Checked>,
    /// The outcome the store holds for this container.
    recorded: Option<&'static str>,
    /// The last [`Checked::removal`] that the store was given.
    kept: Option<RemovalCheck>,
}

impl Slot {
    fn rejected(&self) -> bool {
        self.checked.as_ref().is_some_and(|check| check.rejected)
    }
}

/// Every container of one fleet's record bucket, by key. A setting key holds
/// only its latest value. Every other key can hold several, because a broken
/// copy written over a genuine record must not hide it.
#[derive(Default)]
pub(super) struct Inventory {
    /// The latest cut to use this inventory.
    cut: u64,
    generation: u64,
    slots: BTreeMap<String, Vec<Slot>>,
    book: FleetKeyBook,
    /// Containers left the inventory since their store rows were last pruned.
    prune: bool,
    /// A record is on its way to a guard or the daemon. Its row has to last
    /// until the answer is stored, so nothing is pruned meanwhile.
    delivering: bool,
    watching_hub: bool,
    pub(super) settings_retry: bool,
    shown: BTreeMap<String, Arc<Mutex<shown::Lane>>>,
}

impl Inventory {
    /// Claim the inventory for a cut. A pass of an earlier cut can still be
    /// waiting for a thread when its successor starts, and must not put old
    /// values back.
    pub(super) fn claim(&mut self, cut: u64) -> bool {
        let current = cut >= self.cut;
        if current {
            self.cut = cut;
        }
        current
    }

    /// Say whether a delivery is under way, before each pass.
    pub(super) fn set_delivering(&mut self, delivering: bool) {
        self.delivering = delivering;
    }

    /// Keep a disconnected guard lane in order. A previous cut can still have work to do, and
    /// removals kept on disk matter even when this run has not read a hub yet.
    pub(super) fn resume_without_hub(&mut self, lease: &FleetLease, kept: Vec<BucketEntry>) {
        if self.generation != lease.generation {
            self.slots.clear();
            self.shown.clear();
            self.generation = lease.generation;
        }
        for entry in kept {
            self.apply(entry);
        }
        for slot in self.slots.values_mut().flatten() {
            slot.in_cut = true;
            slot.on_hub = false;
        }
        self.watching_hub = false;
        // The absence of a connection says nothing about which records left the hub.
        self.prune = false;
    }

    pub(super) fn return_grants(&self) -> Vec<Vec<u8>> {
        self.slots
            .values()
            .flatten()
            .filter_map(|slot| {
                let checked = slot
                    .checked
                    .as_ref()
                    .filter(|checked| checked.outcome == "deliver")?;
                let grant = checked
                    .record
                    .as_ref()
                    .filter(|record| record.kind == Kind::Grant)?;
                Some(grant.canonical.clone())
            })
            .collect()
    }

    /// Start from a fresh cut, keeping what was already checked in it.
    pub(super) fn load(&mut self, lease: &FleetLease, entries: Vec<BucketEntry>) {
        let mut known = std::mem::take(&mut self.slots);
        if self.generation != lease.generation {
            // A check names the fleet it was made for.
            known.clear();
            self.shown.clear();
            self.generation = lease.generation;
        }
        for entry in entries {
            let Some(bytes) = entry.bytes else { continue };
            let hash = fingerprint(&bytes);
            let slots = self.slots.entry(entry.key.clone()).or_default();
            if slots.iter().any(|slot| slot.hash == hash) {
                continue;
            }
            let checked = known.get_mut(&entry.key).and_then(|slots| {
                let index = slots.iter().position(|slot| slot.hash == hash)?;
                Some(slots.swap_remove(index))
            });
            let mut slot = checked.unwrap_or(Slot {
                bytes: bytes.into(),
                hash,
                on_hub: true,
                in_cut: true,
                checked: None,
                recorded: None,
                kept: None,
            });
            slot.in_cut = true;
            slot.on_hub = true;
            // The store can have had no room for one that isn't verified.
            slot.kept = slot.kept.filter(|check| *check == RemovalCheck::Verified);
            slots.push(slot);
        }
        self.prune = true;
        self.watching_hub = true;
    }

    /// Follow one change after the cut.
    pub(super) fn apply(&mut self, entry: BucketEntry) {
        let setting = entry.key.starts_with("setting.");
        let Some(bytes) = entry.bytes else {
            // Only a setting ends when its key is deleted. Other records stay
            // valid, but a refused container is of no more use. Keeping those
            // would let anyone who can write the hub grow this map.
            if let Some(slots) = self.slots.get_mut(&entry.key) {
                slots.retain(|slot| !setting && !slot.rejected());
                for slot in slots.iter_mut() {
                    slot.on_hub = false;
                }
                if slots.is_empty() {
                    self.slots.remove(&entry.key);
                }
                self.prune = true;
            }
            return;
        };
        let hash = fingerprint(&bytes);
        let slots = self.slots.entry(entry.key).or_default();
        // Keep earlier versions for conflict checks, not as live hub entries.
        for slot in slots.iter_mut() {
            slot.on_hub = slot.hash == hash;
        }
        if slots.iter().any(|slot| slot.hash == hash) {
            if setting {
                slots.retain(|slot| slot.hash == hash);
            }
            return;
        }
        // The value that replaces a setting from the cut takes its place, so a
        // guard is caught up only after answering the current one.
        let in_cut = setting && slots.iter().any(|slot| slot.in_cut);
        let before = slots.len();
        if setting {
            slots.clear();
        } else {
            slots.retain(|slot| !slot.rejected());
        }
        self.prune |= slots.len() != before;
        slots.push(Slot {
            bytes: bytes.into(),
            hash,
            on_hub: true,
            in_cut,
            checked: None,
            recorded: None,
            kept: None,
        });
    }

    /// How many containers are kept.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.slots.values().map(Vec::len).sum()
    }

    fn use_book(&mut self, book: FleetKeyBook) {
        if self.book != book {
            self.book = book;
            for slot in self.slots.values_mut().flatten() {
                slot.checked = None;
            }
        }
    }

    pub(super) fn settings_need_recheck(&self, book: &FleetKeyBook, now: u64) -> bool {
        &self.book != book
            || self.live_setting_slots().any(|(_, slot)| {
                slot.checked
                    .as_ref()
                    .and_then(|check| check.recheck_at_ms)
                    .is_some_and(|at| at <= now)
            })
    }

    fn live_setting_slots(&self) -> impl Iterator<Item = (&str, &Slot)> {
        self.slots
            .iter()
            .filter(|(key, _)| key.starts_with("setting."))
            .flat_map(|(key, slots)| {
                slots
                    .iter()
                    .filter(|slot| slot.on_hub)
                    .map(move |slot| (key.as_str(), slot))
            })
    }

    pub(super) fn live_settings(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.live_setting_slots()
            .map(|(key, slot)| (key, slot.bytes.as_ref()))
    }
}

#[derive(Default)]
pub(super) struct Sweep {
    /// Guards that must not be told they are caught up yet.
    pub blocked: BTreeSet<String>,
    /// Revokes, denies and lifts first, so that nothing that ends or forbids a
    /// permission waits behind grants.
    pub deliveries: Vec<Delivery>,
    /// Grants and revokes for other computers only, for the guards that list
    /// them, in the same order. No guard waits for these.
    pub for_others: Vec<Delivery>,
    pub shown: BTreeMap<String, shown::Batch>,
    pub settings: SettingsSweep,
    pub next_check: Duration,
    pub changed: bool,
    /// The key of a revoke or deny that this version can't read.
    pub unread_removal: Option<String>,
}

#[derive(Clone)]
pub(super) struct Delivery {
    pub hash: String,
    pub guard: Guard,
    pub bytes: Vec<u8>,
    pub record: Vec<u8>,
    kind: Kind,
    /// The record names only other computers, so no answer about it counts here.
    pub for_others: bool,
    /// Deliver again even if the store already has a delivery and an answer.
    pub replay: bool,
    pub ordinarily_due: bool,
    /// For a lift, the containers of the denies it names, as far as they are
    /// here. The lift is due again once one of them is handed over.
    pub lifted: Vec<String>,
}

impl Delivery {
    /// A deny goes before the lifts, so that they find it.
    fn order(&self) -> u8 {
        match self.kind {
            Kind::Revoke => 0,
            Kind::Deny => 1,
            Kind::DenyLift => 2,
            _ => 3,
        }
    }
}

impl FleetCarrier {
    /// Check what is new, then list what each guard still has to receive.
    #[cfg(test)]
    pub(super) fn sweep(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        inventory: &mut Inventory,
        book: FleetKeyBook,
    ) -> Result<Sweep, String> {
        self.sweep_with_replay(lease, guards, inventory, book, &BTreeSet::new())
    }

    pub(super) fn sweep_with_replay(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        inventory: &mut Inventory,
        book: FleetKeyBook,
        replay: &BTreeSet<String>,
    ) -> Result<Sweep, String> {
        #[cfg(test)]
        self.sweeps.fetch_add(1, Ordering::SeqCst);
        let now = fed_core::time::now_ms();
        let mut sweep = Sweep {
            next_check: DELIVERY_RETRY,
            ..Sweep::default()
        };
        inventory.use_book(book);
        if self.settings_daemon.is_some() {
            sweep.settings.load_devices(&inventory.book)?;
        }
        for (key, slots) in &mut inventory.slots {
            for slot in slots {
                if lease.cancelled.is_cancelled() {
                    return Err("fleet changed".into());
                }
                let current = slot.checked.as_ref().is_some_and(|checked| {
                    checked.recheck_at_ms.is_none_or(|recheck| now < recheck)
                });
                if !current {
                    slot.checked =
                        Some(self.check(lease, &inventory.book, now, key, &slot.bytes)?);
                }
            }
        }
        sweep.changed = self.record_checks(lease, inventory, now)?;
        let marks = self
            .store
            .fleet_marks(&lease.id)
            .map_err(|error| error.to_string())?;
        let mut denies = BTreeMap::new();
        let mut unknown_signers = 0;
        for (key, slots) in &inventory.slots {
            // A broken copy beside a genuine record hides nothing.
            if slots.iter().all(Slot::rejected) {
                let kinds = slots.iter().filter_map(|slot| slot.checked.as_ref());
                for kind in kinds.filter_map(|checked| checked.unread_kind.as_deref()) {
                    if key_takes_away(key) {
                        sweep.unread_removal.get_or_insert_with(|| key.clone());
                    } else if !is_known_kind(kind) {
                        self.note_unknown_kind(kind);
                    }
                }
            }
            for slot in slots {
                let checked = slot.checked.as_ref().expect("every slot was checked");
                if let Some(recheck) = checked.recheck_at_ms {
                    let delay = Duration::from_millis(recheck.saturating_sub(now).max(1));
                    sweep.next_check = sweep.next_check.min(delay);
                }
                let Some(record) = checked.record.as_ref().filter(|_| !checked.rejected) else {
                    continue;
                };
                if record.kind_name == SETTING && record.issuer == settings::GUARD {
                    if let Some(wire) = &checked.wire {
                        sweep.settings.heads.insert(
                            key.clone(),
                            SettingDelivery {
                                id: record.id.clone(),
                                digest: record.digest.clone(),
                                hash: slot.hash.clone(),
                                record: record.canonical.clone(),
                                wire: wire.clone(),
                            },
                        );
                    }
                    continue;
                }
                let guard = guards.get(&record.issuer);
                if checked.others_signer_unknown && guard.is_some_and(|guard| guard.takes_others) {
                    unknown_signers += 1;
                }
                let ready = guard.filter(|guard| guard.ready && guard.kinds.contains(&record.kind));
                let delivered =
                    |guard: &Guard| marks.delivered_to(&slot.hash) == Some(guard.token().as_str());
                let delivery = |guard: &Guard| Delivery {
                    hash: slot.hash.clone(),
                    guard: guard.clone(),
                    bytes: slot.bytes.to_vec(),
                    record: record.canonical.clone(),
                    kind: record.kind,
                    for_others: checked.for_others,
                    replay: false,
                    ordinarily_due: true,
                    lifted: Vec::new(),
                };
                if checked.for_others {
                    if let Some(guard) = ready.filter(|guard| guard.takes_others) {
                        if !delivered(guard) {
                            sweep.for_others.push(delivery(guard));
                        }
                    }
                    continue;
                }
                if checked.outcome != "deliver" {
                    // A held lift holds up nobody. Without it a deny stays in
                    // force, which is safe, and a lift signed after its phone
                    // was removed is held for good.
                    let held = matches!(checked.outcome, "signer_unknown" | "issued_in_future");
                    let blocks = match record.kind {
                        Kind::Revoke | Kind::Deny => true,
                        Kind::Setting => slot.in_cut,
                        _ => false,
                    };
                    if held && blocks {
                        sweep.blocked.insert(record.issuer.clone());
                    }
                    continue;
                }
                let (id, digest) = (&record.id, &record.digest);
                let token = guard.map(Guard::token);
                let by_guard = |spawn: Option<&str>| spawn.is_some() && spawn == token.as_deref();
                let answered = by_guard(marks.answered_by(id, digest));
                // A deny for other computers never comes here, though its lift
                // can. Waiting for it would hold up the guard for good.
                let looked_for_deny =
                    record.kind == Kind::DenyLift && by_guard(marks.lacking_deny(id, digest));
                if slot.in_cut && record.kind != Kind::Grant && !answered && !looked_for_deny {
                    sweep.blocked.insert(record.issuer.clone());
                }
                if record.kind == Kind::Deny {
                    denies.insert((id.clone(), digest.clone()), slot.hash.clone());
                }
                let Some(guard) = ready else { continue };
                let ordinarily_due = !answered || !delivered(guard);
                let replay = replay.contains(&guard.module);
                if ordinarily_due || replay {
                    sweep.deliveries.push(Delivery {
                        ordinarily_due,
                        replay,
                        ..delivery(guard)
                    });
                }
            }
        }
        for delivery in &mut sweep.deliveries {
            if let Ok(Record::DenyLift(lift)) = Record::decode(&delivery.record) {
                delivery.lifted = lift
                    .lifts
                    .into_iter()
                    .filter_map(|deny| denies.get(&(deny.deny_id, deny.deny_digest)).cloned())
                    .collect();
            }
        }
        sweep.deliveries.sort_by_key(Delivery::order);
        sweep.for_others.sort_by_key(Delivery::order);
        sweep.shown = self.select_shown(lease, guards, inventory);
        self.note_unknown_signers(unknown_signers);
        Ok(sweep)
    }

    fn select_shown(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        inventory: &mut Inventory,
    ) -> BTreeMap<String, shown::Batch> {
        let can_show =
            |guard: &Guard| guard.ready && guard.takes_shown && guard.kinds.contains(&Kind::Grant);
        if !inventory.watching_hub {
            return BTreeMap::new();
        }
        let (slots, lanes) = (&inventory.slots, &mut inventory.shown);
        lanes.retain(|module, lane| {
            if !guards.get(module).is_some_and(|guard| guard.takes_shown) {
                return false;
            }
            lane.lock()
                .unwrap_or_else(|p| p.into_inner())
                .sent
                .retain(|(key, digest)| {
                    slots.get(key).is_some_and(|versions| {
                        versions.iter().any(|slot| {
                            slot.on_hub
                                && match slot
                                    .checked
                                    .as_ref()
                                    .and_then(|checked| checked.record.as_ref())
                                {
                                    Some(record) => record.digest == *digest,
                                    None => decode_record(&slot.bytes)
                                        .and_then(|record| record.canonical_digest().ok())
                                        .is_some_and(|held| held == *digest),
                                }
                        })
                    })
                });
            true
        });
        if !guards.values().any(can_show) {
            return BTreeMap::new();
        }
        let resyncs = self
            .resyncs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let checks = |slot: &Slot| {
            slot.checked
                .as_ref()
                .expect("every slot was checked")
                .outcome
        };
        let mut revoked = BTreeSet::new();
        let mut candidates = BTreeMap::<_, Vec<_>>::new();
        for (key, versions) in slots {
            for slot in versions {
                let checked = slot.checked.as_ref().expect("every slot was checked");
                if slot.on_hub {
                    revoked.extend(checked.cancels_grants.iter());
                }
            }
            if versions.iter().any(|slot| {
                checks(slot) == "deliver"
                    || slot
                        .checked
                        .as_ref()
                        .is_some_and(|checked| checked.for_others)
            }) {
                continue;
            }
            for slot in versions.iter().filter(|slot| slot.on_hub) {
                let checked = slot.checked.as_ref().expect("every slot was checked");
                if let Some(grant) = &checked.showable {
                    if guards.get(&grant.issuer).is_some_and(can_show) {
                        let record = checked.record.as_ref().expect("showable grant was checked");
                        candidates.entry(grant.issuer.as_str()).or_default().push((
                            grant,
                            key,
                            &record.digest,
                            &slot.bytes,
                        ));
                    }
                }
            }
        }
        // One result snapshot for the pass; both this lane and status use the
        // same binding and current-key verification.
        let results = self.results.lock().unwrap_or_else(|p| p.into_inner());
        let mut offers = BTreeMap::new();
        for guard in guards.values().filter(|guard| can_show(guard)) {
            let start = shown::Start::of(guard, resyncs.get(&guard.module));
            let lane = lanes.entry(guard.module.clone()).or_insert_with(|| {
                Arc::new(Mutex::new(shown::Lane::new(shown::Start::of(
                    guard,
                    resyncs.get(&guard.module),
                ))))
            });
            if lane.lock().unwrap_or_else(|p| p.into_inner()).start != start {
                *lane = Arc::new(Mutex::new(shown::Lane::new(start)));
            }
            let state = lane.lock().unwrap_or_else(|p| p.into_inner());
            let Some(mut pending) = candidates.remove(guard.module.as_str()) else {
                continue;
            };
            pending.sort_unstable_by(|a, b| {
                (b.0.issued_at_ms, b.1, b.2).cmp(&(a.0.issued_at_ms, a.1, a.2))
            });
            let mut seen = BTreeSet::new();
            let due = pending
                .into_iter()
                .filter(|(grant, key, digest, _)| {
                    !revoked.contains(&grant.id)
                        && seen.insert((*key, *digest))
                        && shown::witnessed(
                            lease,
                            &inventory.book,
                            &results,
                            &self.machine,
                            grant,
                            digest,
                        )
                })
                .take(shown::LIMIT)
                .filter_map(|(_, key, digest, bytes)| {
                    let binding = (key.clone(), digest.clone());
                    (!state.sent.contains(&binding)).then(|| shown::Offer {
                        binding,
                        bytes: bytes.clone(),
                    })
                })
                .collect::<Vec<_>>();
            if !due.is_empty() {
                offers.insert(
                    guard.module.clone(),
                    shown::Batch {
                        lane: lane.clone(),
                        offers: due,
                    },
                );
            }
        }
        offers
    }

    fn check(
        &self,
        lease: &FleetLease,
        book: &FleetKeyBook,
        now: u64,
        key: &str,
        bytes: &[u8],
    ) -> Result<Checked, String> {
        #[cfg(test)]
        self.checks.fetch_add(1, Ordering::SeqCst);
        let (decision, payload) = decide(lease, book, now, &self.machine, bytes);
        let (record, outcome, dropped) = match decision {
            Decision::Deliver(record) => (Some(record), "deliver", false),
            Decision::Hold(reason) => (decode_record(bytes), reason.code(), false),
            Decision::Ignore(Refusal::NotAddressed) => {
                (decode_record(bytes), "not_addressed", false)
            }
            Decision::Ignore(reason) => (None, reason.code(), false),
            Decision::Drop(reason) => (None, reason.code(), true),
        };
        let rejected = |outcome, dropped, removal| Checked {
            outcome,
            rejected: true,
            dropped,
            unread_kind: None,
            record: None,
            wire: None,
            removal,
            for_others: false,
            others_signer_unknown: false,
            showable: None,
            cancels_grants: Vec::new(),
            recheck_at_ms: None,
        };
        let Some(record) = record else {
            // A definite refusal of a readable removal frees its retained
            // bytes. Undecodable slots are not a verdict on a removal.
            let removal = (dropped
                && decode_record(bytes).is_some_and(|record| {
                    is_removal(record.kind()) && bucket_key(&record).ok().as_deref() == Some(key)
                }))
            .then_some(RemovalCheck::Rejected);
            return Ok(Checked {
                unread_kind: unread_kind(outcome, lease, bytes),
                ..rejected(outcome, dropped, removal)
            });
        };
        if bucket_key(&record).ok().as_deref() != Some(key) {
            return Ok(rejected("wrong_slot", true, None));
        }
        let (Some(meta), Ok(canonical)) = (Meta::from_record(&record), record.canonical_bytes())
        else {
            return Ok(rejected(outcome, dropped, None));
        };
        let wire = if outcome == "deliver" && meta.kind == SETTING && meta.issuer == settings::GUARD
        {
            let payload = payload.ok_or("verified fleet setting has no payload")?;
            Some(settings::detach_verified(bytes, &payload)?)
        } else {
            None
        };
        let removal = match outcome {
            _ if !is_removal(record.kind()) => None,
            "deliver" => Some(RemovalCheck::Verified),
            "not_addressed" => {
                decide_for_named(lease, book, now, &self.machine, bytes, &record).map(removal_check)
            }
            _ => Some(RemovalCheck::Held),
        };
        let named = (outcome == "not_addressed"
            && matches!(record.kind(), Kind::Grant | Kind::Revoke))
        .then(|| decide_for_named(lease, book, now, &self.machine, bytes, &record))
        .flatten();
        let digest = fingerprint(&canonical);
        let unknown = matches!(named, Some(Decision::Hold(Refusal::SignerUnknown)));
        let shape = match &record {
            Record::Grant(grant) if outcome == "signer_unknown" || unknown => {
                Some(shown::check_unknown(grant, bytes, &digest, book, now))
            }
            _ => None,
        };
        let (showable, cancels_grants) = match record {
            Record::Grant(ref grant) if shape == Some(Ok(())) => (Some(grant.clone()), Vec::new()),
            Record::Revoke(ref revoke) if removal == Some(RemovalCheck::Verified) => (
                None,
                revoke
                    .cancels
                    .iter()
                    .filter_map(|cancel| match cancel {
                        Cancel::Grant { grant_id, .. } => Some(grant_id.clone()),
                        Cancel::Subject { .. } => None,
                    })
                    .collect(),
            ),
            _ => (None, Vec::new()),
        };
        Ok(Checked {
            outcome,
            rejected: false,
            dropped: false,
            unread_kind: None,
            wire,
            removal,
            for_others: matches!(named, Some(Decision::Deliver(_))),
            others_signer_unknown: unknown,
            showable,
            cancels_grants,
            recheck_at_ms: (outcome == "issued_in_future"
                || shape == Some(Err(Refusal::IssuedInFuture))
                || matches!(named, Some(Decision::Hold(Refusal::IssuedInFuture))))
            .then(|| meta.issued_at_ms.saturating_sub(CLOCK_SKEW_MS)),
            record: Some(CheckedRecord {
                id: meta.id.into(),
                digest,
                issuer: meta.issuer.into(),
                kind: record.kind(),
                kind_name: meta.kind,
                canonical,
                signer_fingerprint: device_signer(bytes),
            }),
        })
    }

    /// Save outcomes the store doesn't hold yet, and drop the rows of
    /// containers that left the hub. Returns whether a status can have changed.
    fn record_checks(
        &self,
        lease: &FleetLease,
        inventory: &mut Inventory,
        now: u64,
    ) -> Result<bool, String> {
        let unrecorded = |slot: &&Slot| slot.checked.as_ref().map(|c| c.outcome) != slot.recorded;
        let mut dropped = 0;
        let mut rows = Vec::new();
        for (key, slots) in &inventory.slots {
            for slot in slots.iter().filter(unrecorded) {
                let checked = slot.checked.as_ref().expect("every slot was checked");
                dropped += u64::from(checked.dropped);
                rows.push(SeenFleetContainer {
                    hash: &slot.hash,
                    key,
                    outcome: checked.outcome,
                    record: checked.record.as_ref().map(|record| {
                        (
                            record.id.as_str(),
                            record.digest.as_str(),
                            record.issuer.as_str(),
                            record.canonical.as_slice(),
                        )
                    }),
                    signer_fingerprint: checked
                        .record
                        .as_ref()
                        .and_then(|record| record.signer_fingerprint.as_deref()),
                });
            }
        }
        let changed = if rows.is_empty() {
            false
        } else {
            self.store
                .fleet_seen(&lease.id, &rows)
                .map_err(|error| error.to_string())?
        };
        self.keep_removals(lease, inventory)?;
        for slot in inventory.slots.values_mut().flatten() {
            slot.recorded = slot.checked.as_ref().map(|checked| checked.outcome);
        }
        self.dropped.fetch_add(dropped, Ordering::Relaxed);
        if inventory.prune && !inventory.delivering {
            let live: Vec<_> = inventory
                .slots
                .values()
                .flatten()
                .map(|slot| slot.hash.as_str())
                .collect();
            self.store
                .fleet_prune(
                    &lease.id,
                    &live,
                    now.saturating_sub(REPLACED_SETTING_KEPT_MS),
                )
                .map_err(|error| error.to_string())?;
            inventory.prune = false;
        }
        Ok(changed)
    }

    /// Keep the revokes, denies and lifts that the store doesn't have yet, for
    /// the next hub that lacks them.
    fn keep_removals(&self, lease: &FleetLease, inventory: &mut Inventory) -> Result<(), String> {
        let is_new = |slot: &Slot| {
            let removal = slot.checked.as_ref().and_then(|checked| checked.removal);
            removal.filter(|_| slot.kept != removal)
        };
        let mut rows = Vec::new();
        let mut rejected = Vec::new();
        for (key, slots) in &inventory.slots {
            for slot in slots {
                if let Some(check) = is_new(slot) {
                    if check == RemovalCheck::Rejected {
                        rejected.push((key.as_str(), slot.hash.as_str()));
                        continue;
                    }
                    rows.push(FleetRemoval {
                        key,
                        hash: &slot.hash,
                        record_digest: slot
                            .checked
                            .as_ref()
                            .and_then(|checked| checked.record.as_ref())
                            .map(|record| record.digest.as_str()),
                        container: &slot.bytes,
                        is_checked: check == RemovalCheck::Verified,
                    });
                }
            }
        }
        if rows.is_empty() && rejected.is_empty() {
            return Ok(());
        }
        let Some(result) = self.while_current(lease, || {
            self.store.fleet_keep_removals(&lease.id, &rows, &rejected)
        }) else {
            return Ok(());
        };
        result.map_err(|error| error.to_string())?;
        for slot in inventory.slots.values_mut().flatten() {
            slot.kept = is_new(slot).or(slot.kept);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn scan(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        initial: &[BucketEntry],
        updated: &[BucketEntry],
    ) -> Result<Sweep, String> {
        self.scan_with_book(lease, guards, initial, updated, &self.book()?)
    }

    #[cfg(test)]
    pub(super) fn scan_with_book(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        initial: &[BucketEntry],
        updated: &[BucketEntry],
        book: &FleetKeyBook,
    ) -> Result<Sweep, String> {
        let mut inventory = Inventory::default();
        inventory.load(lease, initial.to_vec());
        for entry in updated {
            inventory.apply(entry.clone());
        }
        self.sweep(lease, guards, &mut inventory, book.clone())
    }
}

/// What this computer says about a container that is meant for `machine`.
pub(super) fn decide(
    lease: &FleetLease,
    book: &FleetKeyBook,
    now: u64,
    machine: &str,
    bytes: &[u8],
) -> (Decision, Option<Vec<u8>>) {
    let with = |keys| {
        prefilter(
            bytes,
            Context {
                expected_kinds: PERMISSIONS,
                fleet_id: &lease.id,
                machine_id: machine,
                now_ms: now,
                keys: &keys,
                first_apply: false,
            },
        )
    };
    let decided = with(book.current_records());
    if matches!(
        decided.0,
        Decision::Hold(Refusal::SignerUnknown) | Decision::Drop(Refusal::SignatureInvalid)
    ) {
        // The signer may have left. An old key that doesn't fit proves
        // nothing: the computer can have changed its key after leaving, so
        // the first decision stands and its removal is still held.
        let departed = with(book.records());
        if departed.0 != Decision::Drop(Refusal::SignatureInvalid) {
            return departed;
        }
    }
    decided
}

/// Verify a readable removal in its own slot, whichever computers it names.
pub(super) fn judge_removal(
    lease: &FleetLease,
    book: &FleetKeyBook,
    now: u64,
    own: &str,
    key: &str,
    bytes: &[u8],
) -> Option<(RemovalCheck, Record)> {
    let record = decode_record(bytes).filter(|record| is_removal(record.kind()))?;
    if bucket_key(&record).ok().as_deref() != Some(key) {
        return None;
    }
    let decision = decide_for_named(lease, book, now, own, bytes, &record)?;
    Some((removal_check(decision), record))
}

fn removal_check(decision: Decision) -> RemovalCheck {
    match decision {
        Decision::Deliver(_) => RemovalCheck::Verified,
        Decision::Hold(_) => RemovalCheck::Held,
        Decision::Ignore(_) | Decision::Drop(_) => RemovalCheck::Rejected,
    }
}

/// What a computer that the record names would say about it. `cortexkit-fleet-records`
/// looks at the signature only for such a computer.
fn decide_for_named(
    lease: &FleetLease,
    book: &FleetKeyBook,
    now: u64,
    own: &str,
    bytes: &[u8],
    record: &Record,
) -> Option<Decision> {
    let machine = named_computer(own, record)?;
    Some(decide(lease, book, now, machine, bytes).0)
}

pub(super) fn named_computer<'a>(own: &'a str, record: &'a Record) -> Option<&'a str> {
    match Meta::from_record(record)?.computers {
        Some(Computers::Listed(ids)) => ids.first().map(String::as_str),
        _ => Some(own),
    }
}
