//! Per-source limits on inbound federation connections.
//!
//! Two separate limits apply to each source (see [`source_key`]):
//!
//! - **Half-open concurrency.** At accept, before the process-wide half-open
//!   permit and before any byte is read, a source may hold at most a fixed
//!   number of connections that have not yet finished (or failed) their
//!   handshake. This is what stops one source from parking silent connections
//!   in every shared half-open slot and starving other peers' handshakes. The
//!   cap is a small fraction of the process-wide cap, so a few sources cannot
//!   fill it either, and the listener closes a connection that has sent no
//!   first record within its preface timeout, so a silent connection holds
//!   its slots for seconds, not for the whole handshake timeout.
//! - **msg1 rate** (fed-wire §3.4: 6/min, burst 12). A token is charged only
//!   when the listener has read the connection's first record, i.e. its
//!   handshake msg1 (or an unmatched probe preface). An armed matching probe
//!   is attributed separately, without consuming Noise tokens. A connection that opens
//!   and closes without sending anything costs no token, so a dialer that
//!   TCP-probes several candidate addresses in parallel and then handshakes on
//!   one pays for one handshake, not for every probe.
//!
//! Every refusal closes the connection with zero bytes written and nothing
//! logged: pre-authentication replies are forbidden (fed-wire I2), and a
//! per-refusal log line would hand a flooder a log amplifier. This matches the
//! process-wide half-open cap, which also refuses silently.
//!
//! Time is `tokio::time::Instant` so that tests running under tokio's paused
//! clock observe the same refill schedule production does.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use fed_core::time::now_ms as unix_now_ms;

// One holder of an IPv6 /48 controls 65,536 /64s, so without this cap it could
// fill the whole shared 4096-entry source table and lock every new peer out. A
// legitimate site has a handful of devices mid-handshake at once, never 64 /64s
// from one /48. Depleted buckets stay in the table (no eviction), because
// evicting them would hand a flooding /64 a fresh full bucket.
const IPV6_ALLOCATION_SOURCE_CAP: usize = 64;

fn ipv6_allocation(source: IpAddr) -> Option<u128> {
    match source {
        IpAddr::V6(v6) => Some(u128::from(v6) >> 80),
        IpAddr::V4(_) => None,
    }
}

/// A refusal of one inbound connection before authentication, by cause.
///
/// Every refusal closes the connection with zero bytes written and nothing
/// logged, so these counters and the once-a-minute summary below are the
/// only record: a phone that cannot connect can be diagnosed without handing
/// a flooder a log amplifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundDropReason {
    /// The source spent its msg1 token budget (fed-wire §3.4 rate).
    Msg1Rate,
    /// The source was refused at admission: over its half-open allowance, or
    /// the source table (or its IPv6 /48 allowance) had no room for a new
    /// source. All three refuse before any process-wide permit is taken, so
    /// the operator sees them as one source-side cause.
    SourceHalfOpen,
    /// The source was admitted but every process-wide half-open slot was held.
    GlobalHalfOpen,
}

/// Drops of inbound handshakes, counted per [`InboundDropReason`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DropCounts {
    msg1_rate: u64,
    source_half_open: u64,
    global_half_open: u64,
}

impl DropCounts {
    fn add(&mut self, reason: InboundDropReason) {
        match reason {
            InboundDropReason::Msg1Rate => self.msg1_rate += 1,
            InboundDropReason::SourceHalfOpen => self.source_half_open += 1,
            InboundDropReason::GlobalHalfOpen => self.global_half_open += 1,
        }
    }

    fn total(&self) -> u64 {
        self.msg1_rate + self.source_half_open + self.global_half_open
    }
}

/// Lifetime drop totals per reason and the last-drop time, for the health
/// snapshot. The per-minute reset never touches these.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct InboundDropTotals {
    pub(crate) msg1_rate: u64,
    pub(crate) source_half_open: u64,
    pub(crate) global_half_open: u64,
    /// Wall-clock unix ms of the most recent drop; 0 when none was recorded.
    /// Wall clock (not tokio time) because this is an operator-facing
    /// timestamp; the summary window below uses tokio time so paused-clock
    /// tests can drive it.
    pub(crate) last_drop_unix_ms: u64,
}

/// One per-minute summary of refused inbound handshakes. Built under the
/// table lock and logged after it is released, so formatting and I/O never
/// hold the lock the accept path uses.
struct DropSummary {
    counts: DropCounts,
    /// Distinct normalized sources dropped in the window. Saturates at
    /// [`DROP_WINDOW_SOURCE_CAP`]; the per-reason totals still count every
    /// drop.
    sources: usize,
}

impl DropSummary {
    /// The one INFO line per minute, on target `runtime`. It carries only
    /// numbers: never an address, a /64, or anything identifying a source.
    fn log(self) {
        tracing::info!(target: "runtime",
            "inbound handshakes dropped in the last minute: {} (msg1 rate {}, source half-open {}, global half-open {}) from {} {}",
            self.counts.total(),
            self.counts.msg1_rate,
            self.counts.source_half_open,
            self.counts.global_half_open,
            self.sources,
            if self.sources == 1 { "source" } else { "sources" });
    }
}

/// A summary line is emitted at most once per this interval, and only when
/// the window is non-empty.
const DROP_SUMMARY_INTERVAL: Duration = Duration::from_secs(60);
/// Distinct sources remembered per summary window. Sixty-four entries
/// describe a small fleet event precisely; a wider spray still counts every
/// drop in the per-reason totals while the source count saturates here, so a
/// flood of fresh addresses cannot grow memory.
const DROP_WINDOW_SOURCE_CAP: usize = 64;

/// One source's msg1 token bucket. Tokens are whole handshakes; `refilled_at`
/// is the instant from which the next token accrues.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: u32,
    refilled_at: Instant,
}

impl Bucket {
    /// Credit every whole refill interval elapsed since `refilled_at`, capped
    /// at `burst`. A partial interval is kept (by advancing `refilled_at` only
    /// by the intervals credited) so that polling never loses refill time.
    fn refill(&mut self, now: Instant, interval: Duration, burst: u32) {
        if self.tokens >= burst {
            // A full bucket accrues nothing; the next token is earned from the
            // moment one is spent, not from when the bucket last filled.
            self.refilled_at = now;
            return;
        }
        let elapsed = now.saturating_duration_since(self.refilled_at);
        let gained = elapsed.as_nanos() / interval.as_nanos().max(1);
        if gained == 0 {
            return;
        }
        let total = u128::from(self.tokens) + gained;
        if total >= u128::from(burst) {
            self.tokens = burst;
            self.refilled_at = now;
        } else {
            // `total < burst`, so `gained` fits in a u32.
            self.tokens = total as u32;
            self.refilled_at += interval * gained as u32;
        }
    }
}

#[derive(Debug)]
struct Entry {
    /// Connections from this source currently between accept and the end of
    /// their handshake.
    half_open: u32,
    bucket: Bucket,
}

#[derive(Debug)]
struct Table {
    entries: HashMap<IpAddr, Entry>,
    /// How many tracked entries each IPv6 /48 holds, keyed by
    /// [`ipv6_allocation`] and kept in step with `entries` on every insert
    /// and eviction. A new /64 checks its /48's allowance here instead of
    /// counting the whole table under the lock on every accept.
    allocations: HashMap<u128, usize>,
    max_half_open: u32,
    burst: u32,
    interval: Duration,
    max_sources: usize,
    /// When [`Table::evict_stateless`] last swept the table, if ever.
    last_sweep: Option<Instant>,
    /// Drops in the current summary window, per reason.
    window: DropCounts,
    /// Distinct normalized sources dropped in the current window, capped at
    /// [`DROP_WINDOW_SOURCE_CAP`]. Cleared with the window after each summary.
    window_sources: HashSet<IpAddr>,
    /// Lifetime drops per reason; the per-minute reset never touches these.
    lifetime: DropCounts,
    /// When the current window's first drop arrived (tokio time, so
    /// paused-clock tests drive the summary). `None` before the first drop.
    window_started_at: Option<Instant>,
    /// Wall-clock unix ms of the most recent drop; 0 when none was recorded.
    last_drop_unix_ms: u64,
    /// Entries visited by sweeps, so tests can bound the work done under
    /// the lock without timing it.
    #[cfg(test)]
    entry_visits: u64,
}

impl Table {
    /// Tracked /64s inside the IPv6 /48 `allocation`.
    fn allocation_sources(&self, allocation: u128) -> usize {
        self.allocations.get(&allocation).copied().unwrap_or(0)
    }

    /// Start tracking `key`, which must not be tracked yet.
    fn insert(&mut self, key: IpAddr, entry: Entry) {
        // Checked before inserting, so a failed check leaves the table as it
        // was rather than holding a replaced entry under a poisoned lock.
        debug_assert!(
            !self.entries.contains_key(&key),
            "{key} was already tracked"
        );
        self.entries.insert(key, entry);
        if let Some(allocation) = ipv6_allocation(key) {
            *self.allocations.entry(allocation).or_insert(0) += 1;
        }
    }

    /// Forget every entry that carries no state: nothing from it is
    /// half-open and its bucket has refilled to full, so dropping it forgets
    /// nothing.
    ///
    /// The sweep visits every entry under the lock the accept loop takes for
    /// each connection, so it runs at most once per refill interval. Without
    /// that limit, a flood of fresh addresses against a full table would pay
    /// a full-table scan for every connection it opens. An entry with spent
    /// tokens only becomes forgettable as its bucket refills, one token per
    /// interval; the cost of the limit is that an entry freed sooner (its
    /// last connection ended with its bucket still full) can wait up to one
    /// interval before a new source may take its place. Until then the new
    /// source gets the same silent refusal a full table already gives.
    fn evict_stateless(&mut self, now: Instant) {
        if let Some(last) = self.last_sweep {
            if now.saturating_duration_since(last) < self.interval {
                return;
            }
        }
        self.last_sweep = Some(now);
        #[cfg(test)]
        {
            self.entry_visits += self.entries.len() as u64;
        }
        let (interval, burst) = (self.interval, self.burst);
        let allocations = &mut self.allocations;
        self.entries.retain(|key, entry| {
            entry.bucket.refill(now, interval, burst);
            let keep = entry.half_open > 0 || entry.bucket.tokens < burst;
            if !keep {
                if let Some(allocation) = ipv6_allocation(*key) {
                    if let Some(count) = allocations.get_mut(&allocation) {
                        *count -= 1;
                        if *count == 0 {
                            allocations.remove(&allocation);
                        }
                    }
                }
            }
            keep
        });
    }

    /// Count one refused connection. Runs under the table lock the accept
    /// path already holds, so counting takes no lock it does not already
    /// hold. The key must already be normalized by [`source_key`].
    fn record_drop(&mut self, key: IpAddr, reason: InboundDropReason, now: Instant) {
        self.window.add(reason);
        self.lifetime.add(reason);
        // A capped set: precise while few sources drop (one misconfigured
        // phone reads as one source), bounded while many do. Beyond the cap
        // the per-reason totals still count every drop and only the distinct
        // count saturates.
        if self.window_sources.len() < DROP_WINDOW_SOURCE_CAP {
            self.window_sources.insert(key);
        }
        if self.window_started_at.is_none() {
            self.window_started_at = Some(now);
        }
        self.last_drop_unix_ms = unix_now_ms();
    }

    /// Take the window's numbers when a summary is due: the window is
    /// non-empty and a minute has passed since its first drop. The caller
    /// emits the summary after releasing the lock. Lifetime totals are kept.
    fn take_summary_if_due(&mut self, now: Instant) -> Option<DropSummary> {
        let started = self.window_started_at?;
        if self.window.total() == 0 {
            return None;
        }
        if now.saturating_duration_since(started) < DROP_SUMMARY_INTERVAL {
            return None;
        }
        let summary = DropSummary {
            counts: std::mem::take(&mut self.window),
            sources: self.window_sources.len(),
        };
        self.window_sources.clear();
        self.window_started_at = Some(now);
        Some(summary)
    }
}

/// Per-source half-open cap and msg1 token buckets, shared by the accept loop
/// and the per-connection handshake tasks.
#[derive(Debug, Clone)]
pub(crate) struct SourceLimits {
    table: Arc<Mutex<Table>>,
}

fn lock(table: &Mutex<Table>) -> MutexGuard<'_, Table> {
    // Every critical section is a few arithmetic and map updates, or the
    // rate-limited sweep in `Table::evict_stateless`, which updates the
    // per-/48 counts in the same step that removes an entry. None can leave
    // the table inconsistent, so a poisoned lock is still safe to use.
    table
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SourceLimits {
    /// Limits allowing each source `max_half_open` concurrent half-open
    /// connections and `burst` msg1s at once, refilled at `per_minute` per
    /// minute, tracking at most `max_sources` sources at a time.
    pub(crate) fn new(max_half_open: u32, per_minute: u32, burst: u32, max_sources: usize) -> Self {
        assert!(max_half_open > 0 && per_minute > 0 && burst > 0 && max_sources > 0);
        Self {
            table: Arc::new(Mutex::new(Table {
                entries: HashMap::new(),
                allocations: HashMap::new(),
                max_half_open,
                burst,
                interval: Duration::from_secs(60) / per_minute,
                max_sources,
                last_sweep: None,
                window: DropCounts::default(),
                window_sources: HashSet::new(),
                lifetime: DropCounts::default(),
                window_started_at: None,
                last_drop_unix_ms: 0,
                #[cfg(test)]
                entry_visits: 0,
            })),
        }
    }

    /// Reserve one half-open slot for a connection from `source`. Returns
    /// `None` when the source already holds its maximum, or when it is a
    /// source not yet tracked and the table is full of sources that still
    /// carry state. The slot is released when the returned value is dropped.
    ///
    /// A refusal is counted under the table lock this already holds, and a
    /// due per-minute summary is emitted after the lock is released.
    pub(crate) fn try_open(&self, source: IpAddr, now: Instant) -> Option<SourceSlot> {
        let shared = Arc::clone(&self.table);
        let (slot, summary) = {
            let mut table = lock(&self.table);
            let slot = Self::try_open_locked(&mut table, &shared, source_key(source), now);
            let summary = table.take_summary_if_due(now);
            (slot, summary)
        };
        if let Some(summary) = summary {
            summary.log();
        }
        slot
    }

    /// Admission decision with the table lock held. Refusals are recorded
    /// here; the caller emits any due summary after releasing the lock.
    fn try_open_locked(
        table: &mut Table,
        shared: &Arc<Mutex<Table>>,
        key: IpAddr,
        now: Instant,
    ) -> Option<SourceSlot> {
        if !table.entries.contains_key(&key) {
            if let Some(allocation) = ipv6_allocation(key) {
                if table.allocation_sources(allocation) >= IPV6_ALLOCATION_SOURCE_CAP {
                    table.evict_stateless(now);
                    if table.allocation_sources(allocation) >= IPV6_ALLOCATION_SOURCE_CAP {
                        table.record_drop(key, InboundDropReason::SourceHalfOpen, now);
                        return None;
                    }
                }
            }
            if table.entries.len() >= table.max_sources {
                table.evict_stateless(now);
            }
            if table.entries.len() >= table.max_sources {
                // Every tracked source still carries state. Refuse the new
                // source rather than evict one: evicting would let a spray of
                // fresh addresses reset a real flooder's bucket, while refusing
                // keeps memory bounded and fails closed until a bucket refills.
                table.record_drop(key, InboundDropReason::SourceHalfOpen, now);
                return None;
            }
            let burst = table.burst;
            table.insert(
                key,
                Entry {
                    half_open: 0,
                    bucket: Bucket {
                        tokens: burst,
                        refilled_at: now,
                    },
                },
            );
        }
        let max_half_open = table.max_half_open;
        let admitted = {
            let entry = table
                .entries
                .get_mut(&key)
                .expect("entry for this source was just ensured");
            if entry.half_open >= max_half_open {
                false
            } else {
                entry.half_open += 1;
                true
            }
        };
        if !admitted {
            table.record_drop(key, InboundDropReason::SourceHalfOpen, now);
            return None;
        }
        Some(SourceSlot {
            table: Arc::clone(shared),
            key,
        })
    }

    /// Count a refusal that happens where the table lock is not already
    /// held (the process-wide half-open refusal in [`admit_inbound`]): the
    /// same lock admission uses, held briefly, with the summary emitted after
    /// it is released.
    fn record_inbound_drop(&self, source: IpAddr, reason: InboundDropReason, now: Instant) {
        let summary = {
            let mut table = lock(&self.table);
            table.record_drop(source_key(source), reason, now);
            table.take_summary_if_due(now)
        };
        if let Some(summary) = summary {
            summary.log();
        }
    }

    /// Lifetime drop totals per reason and the last-drop time, for the
    /// health snapshot. Takes the table lock briefly; health never degrades
    /// on these numbers.
    pub(crate) fn inbound_drop_totals(&self) -> InboundDropTotals {
        let table = lock(&self.table);
        InboundDropTotals {
            msg1_rate: table.lifetime.msg1_rate,
            source_half_open: table.lifetime.source_half_open,
            global_half_open: table.lifetime.global_half_open,
            last_drop_unix_ms: table.last_drop_unix_ms,
        }
    }

    #[cfg(test)]
    fn tracked_sources(&self) -> usize {
        lock(&self.table).entries.len()
    }

    #[cfg(test)]
    fn entry_visits(&self) -> u64 {
        lock(&self.table).entry_visits
    }

    /// The per-/48 counts must equal a fresh count of the tracked entries.
    #[cfg(test)]
    fn assert_allocation_counts_match_entries(&self) {
        let table = lock(&self.table);
        let mut recounted: HashMap<u128, usize> = HashMap::new();
        for allocation in table.entries.keys().filter_map(|key| ipv6_allocation(*key)) {
            *recounted.entry(allocation).or_insert(0) += 1;
        }
        assert_eq!(table.allocations, recounted, "per-/48 counts drifted");
    }

    #[cfg(test)]
    fn half_open(&self, source: IpAddr) -> u32 {
        lock(&self.table)
            .entries
            .get(&source_key(source))
            .map_or(0, |entry| entry.half_open)
    }

    #[cfg(test)]
    fn tokens(&self, source: IpAddr, now: Instant) -> Option<u32> {
        let mut table = lock(&self.table);
        let (interval, burst) = (table.interval, table.burst);
        table.entries.get_mut(&source_key(source)).map(|entry| {
            entry.bucket.refill(now, interval, burst);
            entry.bucket.tokens
        })
    }
}

/// One connection's hold on its source's half-open allowance. While it is
/// alive its source's entry cannot be evicted, so charging through it always
/// finds the source's bucket.
#[derive(Debug)]
pub(crate) struct SourceSlot {
    table: Arc<Mutex<Table>>,
    key: IpAddr,
}

impl SourceSlot {
    /// Charge one msg1 token to this connection's source at `now`. Returns
    /// false when the source has none left and the connection must be closed
    /// without answering. A refusal is counted under the table lock this
    /// already holds, and a due per-minute summary is emitted after the lock
    /// is released.
    pub(crate) fn charge_msg1(&self, now: Instant) -> bool {
        let (charged, summary) = {
            let mut table = lock(&self.table);
            let charged = Self::charge_msg1_locked(&mut table, self.key, now);
            let summary = table.take_summary_if_due(now);
            (charged, summary)
        };
        if let Some(summary) = summary {
            summary.log();
        }
        charged
    }

    /// Token charge with the table lock held. A refusal is recorded here;
    /// the caller emits any due summary after releasing the lock.
    fn charge_msg1_locked(table: &mut Table, key: IpAddr, now: Instant) -> bool {
        let (interval, burst) = (table.interval, table.burst);
        let exhausted = match table.entries.get_mut(&key) {
            Some(entry) => {
                entry.bucket.refill(now, interval, burst);
                if entry.bucket.tokens == 0 {
                    true
                } else {
                    entry.bucket.tokens -= 1;
                    false
                }
            }
            // Unreachable while this slot is alive; refusing is the safe answer.
            None => return false,
        };
        if exhausted {
            table.record_drop(key, InboundDropReason::Msg1Rate, now);
            return false;
        }
        true
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        if let Some(entry) = lock(&self.table).entries.get_mut(&self.key) {
            entry.half_open = entry.half_open.saturating_sub(1);
        }
    }
}

/// The key a connection source is limited under.
///
/// IPv4 addresses are keyed individually. IPv6 addresses are keyed by their
/// /64 prefix: a single host is routinely assigned a whole /64 (and rotates
/// privacy addresses inside it), so keying by full address would let one
/// source mint an unlimited number of fresh keys. An IPv4-mapped IPv6 address
/// (`::ffff:a.b.c.d`, as seen on a dual-stack socket) is the IPv4 host it
/// names and shares that host's key.
pub(crate) fn source_key(source: IpAddr) -> IpAddr {
    match source {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let prefix = u128::from(v6) & !((1u128 << 64) - 1);
                IpAddr::V6(Ipv6Addr::from(prefix))
            }
        },
    }
}

/// Admission for one accepted inbound connection: the source's half-open
/// allowance first, then a process-wide half-open permit. No msg1 token is
/// charged here; that happens when the first record is read.
///
/// On refusal the stream is dropped here, closing it with zero bytes written
/// and nothing logged, and any slot or permit taken is released.
pub(crate) fn admit_inbound<S>(
    stream: S,
    source: IpAddr,
    limits: &SourceLimits,
    half_open: &Arc<Semaphore>,
    now: Instant,
) -> Option<(S, SourceSlot, OwnedSemaphorePermit)> {
    let slot = limits.try_open(source, now)?;
    let permit = match Arc::clone(half_open).try_acquire_owned().ok() {
        Some(permit) => permit,
        None => {
            // Release the source slot before counting: the refusal is then
            // recorded under the same table lock admission already uses.
            drop(slot);
            limits.record_inbound_drop(source, InboundDropReason::GlobalHalfOpen, now);
            return None;
        }
    };
    Some((stream, slot, permit))
}

#[cfg(test)]
mod half_open_tests;

#[cfg(test)]
mod source_table_cost_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdv_control::{install_test_logger, test_records_since};
    use crate::reachability::{ProbeWatch, PROBE_PREFACE_BYTES};
    use crate::runtime::{
        inspect_listener_stream, ListenerHandshakeError, LISTENER_HALF_OPEN_CAP,
        LISTENER_SOURCE_HALF_OPEN_CAP, MSG1_RATE_BURST, MSG1_RATE_PER_MINUTE,
        MSG1_SOURCE_TABLE_CAP,
    };
    use fed_core::identity::DeviceKeypair;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn production_limits() -> SourceLimits {
        SourceLimits::new(
            LISTENER_SOURCE_HALF_OPEN_CAP,
            MSG1_RATE_PER_MINUTE,
            MSG1_RATE_BURST,
            MSG1_SOURCE_TABLE_CAP,
        )
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(text: &str) -> IpAddr {
        text.parse().expect("test IPv6 literal")
    }

    /// A phone that tries four addresses of this computer 250 ms apart, on a
    /// path slow enough that all four handshakes are open together, stays
    /// within its allowance for three connections in a row.
    #[test]
    fn a_phone_racing_four_addresses_stays_within_its_allowance() {
        let limits = production_limits();
        let source = v4(192, 0, 2, 9);
        let mut now = Instant::now();
        for connection in 1..=3 {
            let slots: Vec<_> = (0..4)
                .map(|_| {
                    now += Duration::from_millis(250);
                    let slot = limits
                        .try_open(source, now)
                        .expect("the source has room for four handshakes at once");
                    assert!(slot.charge_msg1(now), "connection {connection}");
                    slot
                })
                .collect();
            drop(slots);
        }
    }

    /// Charge `count` msg1s to `source` through one short-lived slot.
    fn charge(limits: &SourceLimits, source: IpAddr, count: u32, now: Instant) -> u32 {
        let slot = limits.try_open(source, now).expect("slot for charging");
        (0..count).filter(|_| slot.charge_msg1(now)).count() as u32
    }

    /// At most `LISTENER_SOURCE_HALF_OPEN_CAP` connections from one source may
    /// be half-open at once; the next is refused, another source is
    /// unaffected, and a finished connection frees its slot. (The exact value
    /// is pinned in `half_open_tests`.)
    #[tokio::test(start_paused = true)]
    async fn half_open_cap_is_per_source() {
        let cap = LISTENER_SOURCE_HALF_OPEN_CAP;
        let limits = production_limits();
        let now = Instant::now();
        let a = v4(198, 51, 100, 1);
        let b = v4(198, 51, 100, 2);

        let mut held: Vec<SourceSlot> = (1..=cap)
            .map(|n| {
                limits
                    .try_open(a, now)
                    .unwrap_or_else(|| panic!("half-open connection {n} is within the cap"))
            })
            .collect();
        assert!(
            limits.try_open(a, now).is_none(),
            "the connection over the cap is refused"
        );
        assert!(
            limits.try_open(b, now).is_some(),
            "another source is unaffected"
        );

        held.pop();
        assert_eq!(
            limits.half_open(a),
            cap - 1,
            "a finished connection frees its slot"
        );
        assert!(limits.try_open(a, now).is_some());
    }

    /// fed-wire §3.4: burst 12 msg1s, then one per 10 s (6/min), and one
    /// source's exhaustion does not touch another's bucket.
    #[tokio::test(start_paused = true)]
    async fn msg1_burst_then_refill_per_source() {
        assert_eq!((MSG1_RATE_PER_MINUTE, MSG1_RATE_BURST), (6, 12));
        let limits = production_limits();
        let a = v4(198, 51, 100, 1);
        let b = v4(198, 51, 100, 2);
        let slot = limits.try_open(a, Instant::now()).unwrap();

        for attempt in 1..=12 {
            assert!(
                slot.charge_msg1(Instant::now()),
                "msg1 {attempt} is within the burst"
            );
        }
        assert!(
            !slot.charge_msg1(Instant::now()),
            "13th msg1 exceeds the burst"
        );

        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(
            !slot.charge_msg1(Instant::now()),
            "no token before the 10 s refill interval"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(slot.charge_msg1(Instant::now()), "one token after 10 s");
        assert!(!slot.charge_msg1(Instant::now()), "only one token per 10 s");

        assert_eq!(
            charge(&limits, b, 13, Instant::now()),
            12,
            "second source has its own full burst"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_is_keyed_by_slash_64_and_mapped_v4_by_its_v4_address() {
        let now = Instant::now();

        // Same /64: exhausting one address exhausts its neighbour.
        let limits = production_limits();
        assert_eq!(charge(&limits, v6("2001:db8:1:2::1"), 12, now), 12);
        assert_eq!(
            charge(&limits, v6("2001:db8:1:2:ffff:ffff:ffff:ffff"), 1, now),
            0,
            "an address in the same /64 shares the bucket"
        );
        // A different /64 is a different source.
        assert_eq!(
            charge(&limits, v6("2001:db8:1:3::1"), 1, now),
            1,
            "an address in another /64 has its own bucket"
        );
        // Half-open slots are shared across the /64 too.
        let _held: Vec<_> = (0..LISTENER_SOURCE_HALF_OPEN_CAP)
            .map(|i| {
                limits
                    .try_open(v6(&format!("2001:db8:9:9::{i}")), now)
                    .unwrap()
            })
            .collect();
        assert!(
            limits.try_open(v6("2001:db8:9:9::ff"), now).is_none(),
            "the /64 shares one half-open allowance"
        );

        // IPv4-mapped IPv6 shares its IPv4 address's bucket.
        let limits = production_limits();
        assert_eq!(charge(&limits, v4(203, 0, 113, 9), 12, now), 12);
        assert_eq!(
            charge(&limits, v6("::ffff:203.0.113.9"), 1, now),
            0,
            "IPv4-mapped IPv6 is keyed as its IPv4 address"
        );
    }

    /// At the cap, only an entry with nothing half-open and a full bucket is
    /// evicted to admit a new source; when none qualifies, a new source is
    /// refused and the table does not grow.
    #[tokio::test(start_paused = true)]
    async fn table_is_bounded_evicting_only_stateless_entries() {
        let limits = production_limits();
        let key = |i: usize| IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + i as u32));

        // Source 0 holds a connection open with a full bucket; source 1 spent
        // one token; every other source spent its whole burst.
        let start = Instant::now();
        let held = limits.try_open(key(0), start).unwrap();
        assert_eq!(charge(&limits, key(1), 1, start), 1);
        for i in 2..MSG1_SOURCE_TABLE_CAP {
            assert_eq!(
                charge(&limits, key(i), MSG1_RATE_BURST, start),
                MSG1_RATE_BURST
            );
        }
        assert_eq!(limits.tracked_sources(), MSG1_SOURCE_TABLE_CAP);

        // Nothing is stateless yet, so a new source is refused.
        let newcomer = key(MSG1_SOURCE_TABLE_CAP);
        assert!(
            limits.try_open(newcomer, start).is_none(),
            "a new source is refused when no tracked entry is stateless"
        );
        assert_eq!(limits.tracked_sources(), MSG1_SOURCE_TABLE_CAP);

        // After one refill interval source 1 is full and idle, so it alone may
        // be evicted; source 0 is full but still has a connection open.
        tokio::time::advance(Duration::from_secs(10)).await;
        let later = Instant::now();
        // Keep the newcomer's connection open so it is not itself stateless.
        let _newcomer_slot = limits
            .try_open(newcomer, later)
            .expect("the stateless entry is evicted to admit a new source");
        assert_eq!(limits.tracked_sources(), MSG1_SOURCE_TABLE_CAP);
        assert!(
            limits
                .try_open(key(MSG1_SOURCE_TABLE_CAP + 1), later)
                .is_none(),
            "entries with an open connection or a short bucket are not evicted"
        );
        assert!(
            held.charge_msg1(later),
            "the open connection's source kept its entry"
        );
        // The exhausted flooders kept their state: one token after 10 s, not
        // a fresh burst.
        assert_eq!(charge(&limits, key(2), 2, later), 1);
    }

    /// A connected loopback pair: the accepted server-side stream and the
    /// client that dialled it.
    async fn accepted_pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let addr = listener.local_addr().expect("local addr");
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (accepted.expect("accept").0, client.expect("connect"))
    }

    async fn assert_closed_with_zero_bytes(client: &mut TcpStream) {
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_secs(30), client.read(&mut buf))
            .await
            .expect("refused connection is closed promptly")
            .expect("read after refusal");
        assert_eq!(read, 0, "refused connection wrote {read} bytes");
    }

    #[tokio::test]
    async fn armed_probe_is_attributed_after_source_msg1_budget_exhaustion() {
        let limits = production_limits();
        let source = v4(192, 0, 2, 81);
        let now = Instant::now();
        assert_eq!(
            charge(&limits, source, MSG1_RATE_BURST, now),
            MSG1_RATE_BURST
        );
        let keypair = DeviceKeypair::generate().unwrap();
        let watch = ProbeWatch::default();
        let nonce = [0x37; crate::reachability::PROBE_NONCE_BYTES];
        let receiver = watch.arm(nonce, now).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (server, mut client) = accepted_pair(&listener).await;
        let mut preface = [0; PROBE_PREFACE_BYTES];
        preface[..8].copy_from_slice(crate::reachability::PROBE_MAGIC);
        preface[8..].copy_from_slice(&nonce);
        client.write_all(&preface).await.unwrap();
        let slot = limits.try_open(source, now).unwrap();
        let result =
            inspect_listener_stream(server, &Arc::new(keypair.clone()), &[], &watch, &slot, None)
                .await;
        assert!(
            matches!(result, Ok(None)),
            "armed probe must bypass exhausted msg1 budget"
        );
        assert!(tokio::time::timeout(Duration::from_secs(30), receiver)
            .await
            .expect("armed probe preface did not fire its attribution watch")
            .is_ok());
        assert_closed_with_zero_bytes(&mut client).await;
        drop(slot);
        let (server, mut client) = accepted_pair(&listener).await;
        preface[8] ^= 1;
        client.write_all(&preface).await.unwrap();
        let slot = limits.try_open(source, now).unwrap();
        assert!(
            matches!(
                inspect_listener_stream(
                    server,
                    &Arc::new(keypair.clone()),
                    &[],
                    &watch,
                    &slot,
                    None
                )
                .await,
                Err(ListenerHandshakeError::RateLimited)
            ),
            "unmatched preface remains rate-limited"
        );
        assert_closed_with_zero_bytes(&mut client).await;
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_prefix_spray_does_not_exclude_unrelated_peer() {
        let limits = production_limits();
        let now = Instant::now();
        let mut accepted = 0;
        for subnet in 0..4096u16 {
            let source = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, subnet, 0, 0, 0, 1));
            if let Some(slot) = limits.try_open(source, now) {
                assert!(slot.charge_msg1(now));
                accepted += 1;
            }
        }
        assert!(
            limits.try_open(v6("2001:db8:2::1"), now).is_some(),
            "one /48 must not exclude an unrelated peer"
        );
        assert_eq!(accepted, 64, "exactly 64 stateful /64s per /48");
        assert!(
            limits.try_open(v6("2001:db8:1:1000::1"), now).is_none(),
            "the 65th stateful /64 is refused"
        );
        assert!(
            limits
                .try_open(v6("2001:db8:1:1000::1"), now + Duration::from_secs(10))
                .is_some(),
            "allocation capacity returns when depleted entries refill and drain"
        );
    }

    /// The listener's first-record path charges msg1 tokens, not the TCP
    /// accept: 20 connect-and-close probes leave the whole burst, 12 msg1s
    /// then reach the handshake, and the 13th is closed with zero bytes before
    /// the handshake runs. The source is injected through the slot because
    /// only 127.0.0.1 is configured on macOS loopback by default.
    #[tokio::test]
    async fn connect_and_close_probes_cost_no_msg1_token() {
        let limits = production_limits();
        let source = v4(192, 0, 2, 7);
        let keypair = Arc::new(DeviceKeypair::generate().unwrap());
        let watch = ProbeWatch::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inspect = |stream, slot: SourceSlot| {
            let keypair = &keypair;
            let watch = &watch;
            async move {
                tokio::time::timeout(
                    Duration::from_secs(30),
                    inspect_listener_stream(stream, keypair, &[], watch, &slot, None),
                )
                .await
                .expect("inspection finishes")
            }
        };

        for _ in 0..20 {
            let (server, client) = accepted_pair(&listener).await;
            drop(client);
            let slot = limits.try_open(source, Instant::now()).unwrap();
            let result = inspect(server, slot).await;
            assert!(matches!(result, Err(ListenerHandshakeError::Preface(_))));
        }
        assert_eq!(limits.tokens(source, Instant::now()), Some(MSG1_RATE_BURST));

        // A first record that is not a valid msg1 fails inside the handshake,
        // which proves it got past the rate check.
        let first_record = [0x5au8; PROBE_PREFACE_BYTES];
        for n in 1..=MSG1_RATE_BURST {
            let (server, mut client) = accepted_pair(&listener).await;
            client.write_all(&first_record).await.unwrap();
            client.shutdown().await.unwrap();
            let slot = limits.try_open(source, Instant::now()).unwrap();
            let result = inspect(server, slot).await;
            assert!(
                matches!(result, Err(ListenerHandshakeError::Transport(_))),
                "msg1 {n} reaches the handshake"
            );
        }

        let (server, mut client) = accepted_pair(&listener).await;
        client.write_all(&first_record).await.unwrap();
        client.shutdown().await.unwrap();
        let slot = limits.try_open(source, Instant::now()).unwrap();
        let result = inspect(server, slot).await;
        assert!(
            matches!(result, Err(ListenerHandshakeError::RateLimited)),
            "the 13th msg1 is refused before the handshake"
        );
        assert_closed_with_zero_bytes(&mut client).await;
    }

    /// A connection over its source's half-open cap is closed with zero bytes
    /// written and consumes neither a process-wide permit nor a msg1 token;
    /// one refused by the process-wide cap gives its source slot back.
    #[tokio::test]
    async fn over_cap_connection_takes_no_permit_and_no_token() {
        let now = Instant::now();
        let limits = production_limits();
        let half_open = Arc::new(Semaphore::new(LISTENER_HALF_OPEN_CAP));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = v4(192, 0, 2, 44);

        let mut admitted = Vec::new();
        for _ in 0..LISTENER_SOURCE_HALF_OPEN_CAP {
            let (server, client) = accepted_pair(&listener).await;
            let admission = admit_inbound(server, source, &limits, &half_open, now)
                .expect("within the per-source cap");
            admitted.push((admission, client));
        }
        let cap = LISTENER_SOURCE_HALF_OPEN_CAP as usize;
        assert_eq!(half_open.available_permits(), LISTENER_HALF_OPEN_CAP - cap);

        let (server, mut client) = accepted_pair(&listener).await;
        assert!(
            admit_inbound(server, source, &limits, &half_open, now).is_none(),
            "the connection over the per-source cap is refused"
        );
        assert_eq!(
            half_open.available_permits(),
            LISTENER_HALF_OPEN_CAP - cap,
            "the refused connection holds no process-wide permit"
        );
        assert_eq!(
            limits.tokens(source, now),
            Some(MSG1_RATE_BURST),
            "no msg1 token is charged at accept"
        );
        assert_closed_with_zero_bytes(&mut client).await;

        // With every process-wide permit held, a fresh source is refused and
        // its slot is released rather than leaked.
        let held = Arc::clone(&half_open)
            .try_acquire_many_owned((LISTENER_HALF_OPEN_CAP - cap) as u32)
            .unwrap();
        let other = v4(192, 0, 2, 45);
        let (server, mut client) = accepted_pair(&listener).await;
        assert!(admit_inbound(server, other, &limits, &half_open, now).is_none());
        assert_eq!(limits.half_open(other), 0);
        assert_closed_with_zero_bytes(&mut client).await;
        drop(held);
    }

    /// Follow the public listener's explicit delegate as well as its own body:
    /// neither may acquire a half-open permit outside source admission.
    fn run_listener_admission(source: &str) -> (bool, bool) {
        let start = source
            .find("pub async fn run_listener(")
            .expect("run_listener is defined in runtime.rs");
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").expect("run_listener body ends")];
        let helper = if body.contains("run_listener_with_pairing_limits(") {
            let start = source
                .find("async fn run_listener_with_pairing_limits(")
                .expect("listener delegate exists");
            let rest = &source[start..];
            &rest[..rest.find("\n}\n").expect("listener delegate ends")]
        } else {
            ""
        };
        (
            body.contains("admit_inbound(") || helper.contains("admit_inbound("),
            body.contains("try_acquire") || helper.contains("try_acquire"),
        )
    }

    /// The tests above exercise `admit_inbound` and `inspect_listener_stream`;
    /// this pins that the production accept loop actually goes through the
    /// admission, rather than taking a half-open permit on its own.
    #[test]
    fn run_listener_admits_through_the_source_limits() {
        // Self-test before scanning runtime.rs, so a blind scanner fails here
        // instead of passing: it must report a permit acquired inside
        // `run_listener`'s body, and must not attribute an admission call in
        // the following function to `run_listener`.
        let planted = "pub async fn run_listener() {\n    let permit = limits.try_acquire();\n}\nfn next() {\n    admit_inbound();\n}\n";
        assert_eq!(run_listener_admission(planted), (false, true));
        let delegated = "pub async fn run_listener() {\n    let permit = limits.try_acquire();\n    run_listener_with_pairing_limits();\n}\nasync fn run_listener_with_pairing_limits() {\n    admit_inbound();\n}\n";
        assert_eq!(run_listener_admission(delegated), (true, true));

        let (admits, takes_own_permit) =
            run_listener_admission(include_str!("runtime/listener.rs"));
        assert!(
            admits,
            "run_listener must admit connections through admit_inbound"
        );
        assert!(
            !takes_own_permit,
            "run_listener must not take a half-open permit outside admit_inbound"
        );
    }

    /// INFO message bodies on target `runtime` since `mark`. Tests run in
    /// parallel into one shared sink, so each summary test filters for its
    /// own exact line (every test below uses distinct counts).
    fn runtime_info_since(mark: usize) -> Vec<String> {
        test_records_since(mark)
            .into_iter()
            .filter(|record| record.target == "runtime" && record.level == tracing::Level::INFO)
            .map(|record| record.message)
            .collect()
    }

    /// Summary lines since `mark` exactly equal to `expected`.
    fn summary_lines_since(mark: usize, expected: &str) -> Vec<String> {
        runtime_info_since(mark)
            .into_iter()
            .filter(|message| message == expected)
            .collect()
    }

    /// Every refusal path counts its own reason: an over-cap source, an
    /// exhausted msg1 budget, and a full process-wide cap each increment
    /// only their counter, and the first drop stamps the last-drop time.
    #[tokio::test(start_paused = true)]
    async fn drops_in_each_reason_increment_the_right_counter() {
        let limits = production_limits();
        let now = Instant::now();

        // Source half-open: fill one source's allowance, then refuse two more.
        let capped = v4(203, 0, 113, 7);
        let held: Vec<_> = (0..LISTENER_SOURCE_HALF_OPEN_CAP)
            .map(|_| limits.try_open(capped, now).expect("within the cap"))
            .collect();
        assert!(limits.try_open(capped, now).is_none());
        assert!(limits.try_open(capped, now).is_none());
        let totals = limits.inbound_drop_totals();
        assert_eq!(totals.source_half_open, 2);
        assert_eq!(totals.msg1_rate, 0);
        assert_eq!(totals.global_half_open, 0);
        assert_ne!(
            totals.last_drop_unix_ms, 0,
            "the first drop stamps the last-drop time"
        );
        drop(held);

        // msg1 rate: exhaust a fresh source's burst, then overdraw twice.
        let metered = v4(203, 0, 113, 8);
        assert_eq!(
            charge(&limits, metered, MSG1_RATE_BURST, now),
            MSG1_RATE_BURST
        );
        let slot = limits.try_open(metered, now).unwrap();
        assert!(!slot.charge_msg1(now));
        assert!(!slot.charge_msg1(now));
        drop(slot);
        let totals = limits.inbound_drop_totals();
        assert_eq!(totals.msg1_rate, 2);
        assert_eq!(totals.source_half_open, 2);
        assert_eq!(totals.global_half_open, 0);

        // Global half-open: no process-wide permit left for a fresh source.
        let half_open = Arc::new(Semaphore::new(0));
        let crowded = v4(203, 0, 113, 9);
        assert!(
            admit_inbound((), crowded, &limits, &half_open, now).is_none(),
            "a connection with no process-wide permit is refused"
        );
        assert_eq!(
            limits.half_open(crowded),
            0,
            "the refused connection keeps no source slot"
        );
        let totals = limits.inbound_drop_totals();
        assert_eq!(totals.msg1_rate, 2);
        assert_eq!(totals.source_half_open, 2);
        assert_eq!(totals.global_half_open, 1);
    }

    /// The per-minute summary logs once with the window's numbers, then
    /// stays quiet: no second line in the same minute, and no line at all
    /// when nothing was dropped.
    #[tokio::test(start_paused = true)]
    async fn drop_summary_logs_once_per_minute_then_goes_quiet() {
        let mark = install_test_logger();
        let limits = production_limits();
        let start = Instant::now();

        // 5 msg1 overdraws from one source, 2 over-cap admissions from
        // another: 7 drops from 2 sources.
        let metered = v4(198, 51, 100, 21);
        assert_eq!(
            charge(&limits, metered, MSG1_RATE_BURST, start),
            MSG1_RATE_BURST
        );
        let slot = limits.try_open(metered, start).unwrap();
        for _ in 0..5 {
            assert!(!slot.charge_msg1(start));
        }
        drop(slot);
        let capped = v4(198, 51, 100, 22);
        let held: Vec<_> = (0..LISTENER_SOURCE_HALF_OPEN_CAP)
            .map(|_| limits.try_open(capped, start).unwrap())
            .collect();
        assert!(limits.try_open(capped, start).is_none());
        assert!(limits.try_open(capped, start).is_none());
        drop(held);

        // A summary is due only after the minute passes: a fresh admission
        // flushes the window without adding to it.
        tokio::time::advance(Duration::from_secs(61)).await;
        let flushed = v4(198, 51, 100, 23);
        let _flushed = limits
            .try_open(flushed, Instant::now())
            .expect("a fresh source is admitted");
        let expected = "inbound handshakes dropped in the last minute: 7 \
            (msg1 rate 5, source half-open 2, global half-open 0) from 2 sources";
        assert_eq!(summary_lines_since(mark, expected).len(), 1);

        // Another drop in the same minute is counted but not logged again.
        let held: Vec<_> = (0..LISTENER_SOURCE_HALF_OPEN_CAP)
            .map(|_| limits.try_open(capped, Instant::now()).unwrap())
            .collect();
        assert!(limits.try_open(capped, Instant::now()).is_none());
        drop(held);
        assert_eq!(
            summary_lines_since(mark, expected).len(),
            1,
            "no second line in the same minute"
        );

        // An idle minute logs nothing: a limiter with no drops stays silent
        // across the minute boundary, and time passing alone emits nothing.
        let idle = production_limits();
        tokio::time::advance(Duration::from_secs(61)).await;
        let _idle = idle.try_open(v4(198, 51, 100, 24), Instant::now());
        assert_eq!(
            summary_lines_since(mark, expected).len(),
            1,
            "no summary when nothing was dropped"
        );
    }

    /// The summary line carries only numbers: no address, /64, or anything
    /// identifying a source, even when the drops come from two families.
    #[tokio::test(start_paused = true)]
    async fn summary_line_carries_counts_but_no_addresses() {
        let mark = install_test_logger();
        let limits = production_limits();
        let start = Instant::now();

        let dialer = v4(203, 0, 113, 97);
        assert_eq!(
            charge(&limits, dialer, MSG1_RATE_BURST, start),
            MSG1_RATE_BURST
        );
        let slot = limits.try_open(dialer, start).unwrap();
        for _ in 0..3 {
            assert!(!slot.charge_msg1(start));
        }
        drop(slot);
        let other = v6("2001:db8:7::1");
        let held: Vec<_> = (0..LISTENER_SOURCE_HALF_OPEN_CAP)
            .map(|_| limits.try_open(other, start).unwrap())
            .collect();
        assert!(limits.try_open(other, start).is_none());
        drop(held);

        tokio::time::advance(Duration::from_secs(61)).await;
        let _flushed = limits
            .try_open(v4(203, 0, 113, 98), Instant::now())
            .expect("a fresh source is admitted");
        let expected = "inbound handshakes dropped in the last minute: 4 \
            (msg1 rate 3, source half-open 1, global half-open 0) from 2 sources";
        let lines = summary_lines_since(mark, expected);
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(
            !line.contains("203.0.113.97"),
            "the line must not carry the IPv4 source: {line}"
        );
        assert!(
            !line.contains("2001"),
            "the line must not carry the IPv6 /64: {line}"
        );
    }

    /// Distinct sources per window are bounded: 100 distinct sources each
    /// refused once count 100 drops while the source count saturates at the
    /// cap instead of growing with the flood.
    #[tokio::test(start_paused = true)]
    async fn distinct_sources_per_window_are_bounded() {
        let mark = install_test_logger();
        let limits = production_limits();
        let start = Instant::now();

        let mut held = Vec::new();
        for n in 0..100u32 {
            let source = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n));
            for _ in 0..LISTENER_SOURCE_HALF_OPEN_CAP {
                held.push(limits.try_open(source, start).expect("within the cap"));
            }
            assert!(limits.try_open(source, start).is_none());
        }
        drop(held);

        tokio::time::advance(Duration::from_secs(61)).await;
        let _flushed = limits
            .try_open(v4(198, 51, 100, 99), Instant::now())
            .expect("a fresh source is admitted");
        let expected = "inbound handshakes dropped in the last minute: 100 \
            (msg1 rate 0, source half-open 100, global half-open 0) from 64 sources";
        assert_eq!(summary_lines_since(mark, expected).len(), 1);
        let totals = limits.inbound_drop_totals();
        assert_eq!(totals.source_half_open, 100);
        assert_eq!(totals.msg1_rate, 0);
        assert_eq!(totals.global_half_open, 0);
    }
}
