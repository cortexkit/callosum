//! The module's poison policy for `std` locks, in two tiers.
//!
//! A mutex is poisoned once a thread panics while holding it. What to do next
//! depends on what the lock guards, so there are two tiers of helper and every
//! call site is visibly making one of the two choices.
//!
//! **Tier 1 — recover and continue.** Caches and bookkeeping whose loss or
//! staleness cannot widen what a peer may do: the counter mint, wake flags,
//! the relay-retention schedule, health readiness, retry-task slots and test
//! hooks. A guard that panicked may have left one of these half-updated, and
//! refusing every later access would turn one failed thread into a dead
//! daemon. [`lock`] and [`write`] recover the data with `into_inner` and keep
//! using it.
//!
//! **Tier 2 — fail closed.** Locks whose contents decide admission or safety:
//! the epoch-poison cache, the ledger orphan-release queue, the peer admission
//! gate, authority domains, and anything that feeds effective-verification,
//! exposure or tombstone checks. Recovering one of these could trust state the
//! store does not hold — a missed epoch alarm would let a duplicate mutation
//! replay — so the refusal the code had before this policy stays exactly as it
//! was. The `lock_or_refuse*` helpers hand that poison back, and the caller
//! keeps its existing refusal branch (an admission gate that closes, a
//! `false`, an `Err` it already returned, a logged refusal after a commit).
//!
//! When a call site is not clearly tier 1, it is tier 2.

use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Tier 1: lock `lock`, recovering the guard from a poisoned mutex.
pub fn lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Tier 1 for a read/write lock: write-lock `lock`, recovering the guard from
/// a poisoned lock.
pub fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

/// Tier 2: lock `lock`, handing a poisoned mutex back to the caller.
/// Recovering the guard is the dangerous choice for safety state, so the
/// caller decides what its existing refusal means.
pub fn lock_or_refuse<T>(
    lock: &Mutex<T>,
) -> Result<MutexGuard<'_, T>, PoisonError<MutexGuard<'_, T>>> {
    lock.lock()
}

/// Tier 2 for a read/write lock: write-lock `lock`, handing a poisoned lock
/// back to the caller.
///
/// Its production writer is the authority boot read, which the org plane being
/// unwired leaves with nothing to install; it stays in the shipped build per
/// the owner's ruling.
// org plane deliberately unwired; boot read kept per owner ruling
#[cfg_attr(not(test), allow(dead_code))]
pub fn lock_or_refuse_write<T>(
    lock: &RwLock<T>,
) -> Result<RwLockWriteGuard<'_, T>, PoisonError<RwLockWriteGuard<'_, T>>> {
    lock.write()
}

/// Tier 2 for a read/write lock: read-lock `lock`, handing a poisoned lock
/// back to the caller.
pub fn lock_or_refuse_read<T>(
    lock: &RwLock<T>,
) -> Result<RwLockReadGuard<'_, T>, PoisonError<RwLockReadGuard<'_, T>>> {
    lock.read()
}
