//! The records the hub holds, each checked once.
//!
//! Checking a container verifies a signature, so a result is kept with the
//! container until the key book changes. A pass over the records then costs
//! two store reads, however often a guard or the hub asks for one.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
    time::Duration,
};

use cortexkit_fleet_records::{
    bucket_key, fingerprint, result::State, Context, Kind, Record, Refusal,
};
use subc_protocol::fleet_settings::FleetDeliverRecord;

use super::{
    keybook::FleetKeyBook,
    protocol::{decode_record, prefilter, Decision, Meta, CLOCK_SKEW_MS, PERMISSIONS},
    settings::{self, SettingDelivery, SettingsSweep},
    BucketEntry, FleetCarrier, FleetLease, Guard, Guards, SETTING,
};
use crate::store::SeenFleetContainer;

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
    record: Option<CheckedRecord>,
    /// A verified daemon setting in the form the daemon takes.
    wire: Option<FleetDeliverRecord>,
    /// When a container from the future is worth checking again.
    recheck_at_ms: Option<u64>,
}

struct CheckedRecord {
    id: String,
    digest: String,
    issuer: String,
    kind: Kind,
    kind_name: &'static str,
    canonical: Vec<u8>,
}

struct Slot {
    bytes: Vec<u8>,
    hash: String,
    /// Whether a guard must answer this record before it is caught up.
    in_cut: bool,
    checked: Option<Checked>,
    /// The outcome the store holds for this container.
    recorded: Option<&'static str>,
}

impl Slot {
    fn rejected(&self) -> bool {
        self.checked.as_ref().is_some_and(|check| check.rejected)
    }
}

/// Every container of one fleet's record bucket, by key. A grant or revoke key
/// can hold several, because a broken copy written over a genuine record must
/// not hide it. A setting key holds only its latest value.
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

    /// Start from a fresh cut, keeping what was already checked in it.
    pub(super) fn load(&mut self, lease: &FleetLease, entries: Vec<BucketEntry>) {
        let mut known = std::mem::take(&mut self.slots);
        if self.generation != lease.generation {
            // A check names the fleet it was made for.
            known.clear();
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
            slots.push(Slot {
                in_cut: true,
                ..checked.unwrap_or(Slot {
                    bytes,
                    hash,
                    in_cut: true,
                    checked: None,
                    recorded: None,
                })
            });
        }
        self.prune = true;
    }

    /// Follow one change after the cut.
    pub(super) fn apply(&mut self, entry: BucketEntry) {
        let setting = entry.key.starts_with("setting.");
        let Some(bytes) = entry.bytes else {
            // A grant or revoke stays valid when its key is deleted, but a
            // refused container is of no more use. Keeping those would let
            // anyone who can write the hub grow this map.
            if let Some(slots) = self.slots.get_mut(&entry.key) {
                slots.retain(|slot| !setting && !slot.rejected());
                if slots.is_empty() {
                    self.slots.remove(&entry.key);
                }
                self.prune = true;
            }
            return;
        };
        let hash = fingerprint(&bytes);
        let slots = self.slots.entry(entry.key).or_default();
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
            bytes,
            hash,
            in_cut,
            checked: None,
            recorded: None,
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
}

#[derive(Default)]
pub(super) struct Sweep {
    /// Guards that must not be told they are caught up yet.
    pub blocked: BTreeSet<String>,
    /// Revokes first, so a removed permission never waits behind grants.
    pub deliveries: Vec<Delivery>,
    pub settings: SettingsSweep,
    pub next_check: Duration,
    pub changed: bool,
}

#[derive(Clone)]
pub(super) struct Delivery {
    pub hash: String,
    pub guard: Guard,
    pub bytes: Vec<u8>,
    pub record: Vec<u8>,
    revoke: bool,
}

impl FleetCarrier {
    /// Check what is new, then list what each guard still has to receive.
    pub(super) fn sweep(
        &self,
        lease: &FleetLease,
        guards: &Guards,
        inventory: &mut Inventory,
        book: FleetKeyBook,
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
        for (key, slots) in &inventory.slots {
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
                let revoke = record.kind == Kind::Revoke;
                if checked.outcome != "deliver" {
                    let held = matches!(checked.outcome, "signer_unknown" | "issued_in_future");
                    if held && (revoke || (slot.in_cut && record.kind == Kind::Setting)) {
                        sweep.blocked.insert(record.issuer.clone());
                    }
                    continue;
                }
                let answered = guard.is_some_and(|guard| {
                    marks
                        .answered_by(&record.id, &record.digest)
                        .is_some_and(|spawn| spawn == guard.token())
                });
                if !answered && slot.in_cut && matches!(record.kind, Kind::Revoke | Kind::Setting) {
                    sweep.blocked.insert(record.issuer.clone());
                }
                let Some(guard) =
                    guard.filter(|guard| guard.ready && guard.kinds.contains(&record.kind))
                else {
                    continue;
                };
                if !answered || marks.delivered_to(&slot.hash) != Some(guard.token().as_str()) {
                    sweep.deliveries.push(Delivery {
                        hash: slot.hash.clone(),
                        guard: guard.clone(),
                        bytes: slot.bytes.clone(),
                        record: record.canonical.clone(),
                        revoke,
                    });
                }
            }
        }
        sweep.deliveries.sort_by_key(|delivery| !delivery.revoke);
        Ok(sweep)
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
        let decide = |keys| {
            prefilter(
                bytes,
                Context {
                    expected_kinds: PERMISSIONS,
                    fleet_id: &lease.id,
                    machine_id: &self.machine,
                    now_ms: now,
                    keys: &keys,
                    first_apply: false,
                },
            )
        };
        let (mut decision, mut payload) = decide(book.current_records());
        if matches!(
            decision,
            Decision::Hold(Refusal::SignerUnknown) | Decision::Drop(Refusal::SignatureInvalid)
        ) {
            // The signer may have left. An old key that doesn't fit proves
            // nothing: the computer can have changed its key after leaving, so
            // the first decision stands and its removal is still held.
            let departed = decide(book.records());
            if departed.0 != Decision::Drop(Refusal::SignatureInvalid) {
                (decision, payload) = departed;
            }
        }
        let (record, outcome, dropped) = match decision {
            Decision::Deliver(record) => (Some(record), "deliver", false),
            Decision::Hold(reason) => (decode_record(bytes), reason.code(), false),
            Decision::Ignore(Refusal::NotAddressed) => {
                (decode_record(bytes), "not_addressed", false)
            }
            Decision::Ignore(reason) => (None, reason.code(), false),
            Decision::Drop(reason) => (None, reason.code(), true),
        };
        let rejected = |outcome, dropped| Checked {
            outcome,
            rejected: true,
            dropped,
            record: None,
            wire: None,
            recheck_at_ms: None,
        };
        let Some(record) = record else {
            return Ok(rejected(outcome, dropped));
        };
        if bucket_key(&record).ok().as_deref() != Some(key) {
            return Ok(rejected("wrong_slot", true));
        }
        let (Some(meta), Ok(canonical)) = (Meta::from_record(&record), record.canonical_bytes())
        else {
            return Ok(rejected(outcome, dropped));
        };
        let wire = if outcome == "deliver" && meta.kind == SETTING && meta.issuer == settings::GUARD
        {
            let payload = payload.ok_or("verified fleet setting has no payload")?;
            Some(settings::detach_verified(bytes, &payload)?)
        } else {
            None
        };
        Ok(Checked {
            outcome,
            rejected: false,
            dropped: false,
            wire,
            recheck_at_ms: (outcome == "issued_in_future")
                .then(|| meta.issued_at_ms.saturating_sub(CLOCK_SKEW_MS)),
            record: Some(CheckedRecord {
                id: meta.id.into(),
                digest: fingerprint(&canonical),
                issuer: meta.issuer.into(),
                kind: record.kind(),
                kind_name: meta.kind,
                canonical,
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

/// Whether a stored answer settles its record. A guard that is still waiting
/// has not decided anything yet.
pub(crate) fn settles(answer: &[u8]) -> bool {
    matches!(Record::decode(answer), Ok(Record::Result(result)) if result.state != State::Waiting)
}
