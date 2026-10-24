//! One poison policy for the module's runtime and store lock helpers.
//!
//! A `std` mutex or read/write lock is poisoned once a thread panics while
//! holding it. These locks guard caches and projection state whose fields are
//! either replaced as a whole or carry their own fences, so refusing every
//! later access would only turn one failed thread into a dead daemon: the
//! federation module keeps serving and the fence decides what is safe.
//!
//! The rule everywhere is therefore *recover and continue*: a store or runtime
//! cache that holds no safety decision recovers the data with `into_inner` and
//! keeps using it. Poison still triggers whatever fail-closed reaction the
//! lock's owner documents — for example the peer admission state publishes its
//! closed mutation gate — and the recovered guard is used after that.
//!
//! The helpers here exist so the choice is stated in one place and every
//! caller is visibly making the same one.

use std::sync::{
    Mutex, MutexGuard, PoisonError, RwLock, RwLockWriteGuard,
};

/// Lock `lock`, recovering the guard from a poisoned mutex.
pub fn lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Write-lock `lock`, recovering the guard from a poisoned read/write lock.
pub fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}
