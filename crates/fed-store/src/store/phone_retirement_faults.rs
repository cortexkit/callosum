use crate::store::{RosterJournalEntry, StoreError};
use std::{cell::RefCell, fs::File, io, io::Write as _};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::store) enum Fault {
    PartialLine,
    Sync,
    BeforeCommit,
    AfterCommit,
    RepairSync,
    RecoveryRead,
}

thread_local! {
    // Retirement and its recovery run synchronously on the calling thread.
    static ARMED: RefCell<Vec<Fault>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn arm(faults: &[Fault]) {
    ARMED.with_borrow_mut(|armed| {
        assert!(armed.is_empty(), "unused retirement faults: {armed:?}");
        armed.extend_from_slice(faults);
    });
}

pub(super) fn assert_used() {
    ARMED.with_borrow(|armed| assert!(armed.is_empty(), "unused retirement faults: {armed:?}"));
}

fn take(fault: Fault) -> bool {
    ARMED.with_borrow_mut(|armed| {
        if let Some(i) = armed.iter().position(|point| *point == fault) {
            armed.swap_remove(i);
            true
        } else {
            false
        }
    })
}

pub(in crate::store) fn journal_write(
    file: &mut File,
    entry: &RosterJournalEntry,
    line: &str,
) -> Option<io::Result<()>> {
    let bytes = line.as_bytes();
    let amount = match entry {
        RosterJournalEntry::Retire { .. } if take(Fault::PartialLine) => bytes.len() / 2,
        RosterJournalEntry::Retire { .. } if take(Fault::Sync) => bytes.len(),
        RosterJournalEntry::Repair { .. } if take(Fault::RepairSync) => bytes.len(),
        _ => return None,
    };
    Some(
        file.write_all(&bytes[..amount])
            .and_then(|_| Err(io::Error::other("injected journal write or sync failure"))),
    )
}

fn fail(fault: Fault, phase: &str) -> Result<(), StoreError> {
    if take(fault) {
        Err(StoreError::Backend(format!("injected error {phase}")))
    } else {
        Ok(())
    }
}

pub(super) fn before_commit() -> Result<(), StoreError> {
    fail(Fault::BeforeCommit, "after sync and before commit")
}

pub(super) fn after_commit() -> Result<(), StoreError> {
    fail(Fault::AfterCommit, "reported after commit took effect")
}

pub(super) fn before_recovery_read() -> Result<(), StoreError> {
    fail(
        Fault::RecoveryRead,
        "reading the store after a retirement failed",
    )
}
