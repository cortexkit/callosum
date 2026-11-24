use std::time::SystemTime;

use fed_core::{cpair::MachineId, identity::PublicKey, remote_pair};

use crate::{ClientStore, StoreError};

/// The local identity of a single start, independent of the target's window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingStart {
    /// An OS-random value that also distinguishes starts across engine replacement.
    pub id: [u8; 32],
    /// The selected target's static key.
    pub target: PublicKey,
    /// The device's configured leaf class for this ceremony.
    pub class: remote_pair::Class,
}

/// A claimed start, tied to the target's authenticated first frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingClaim {
    /// The exact local start that won the claim.
    pub start: PairingStart,
    /// The authenticated target window, including the confirmer and class.
    pub binding: remote_pair::Binding,
    /// The final Noise handshake hash identifies the winning carrier.
    pub handshake_hash: remote_pair::Hash,
}

/// A local affirmative match, usable solely for a one-question status lookup.
/// It contains no nonces and cannot resume the ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingReceipt {
    /// The matched start and authenticated target key.
    pub start: PairingStart,
    /// The target's window and the transcript the user matched.
    pub attempt: remote_pair::Attempt,
    /// Local wall-clock time at which the match was recorded.
    pub matched_at: SystemTime,
}

/// The device's sole saved remote pairing record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingRecord {
    /// Waiting for a target window. Only the creating engine may use it.
    Pending(PairingStart),
    /// A single authenticated connection won the commit claim.
    Claimed(PairingClaim),
    /// The exact claim was consumed and can never claim or resume again.
    Consumed(PairingClaim),
    /// The user matched this exact transcript; only its status can be recovered.
    Matched(PairingReceipt),
}

/// Durable state for the device (D) role only. Implement this alongside
/// [`ClientStore`] on the backend that owns peer pins. All methods run on the
/// blocking pool; reads must not return speculative or uncertain state.
pub trait RemotePairingStore: ClientStore {
    /// Durably replace any previous record (including a receipt) with this pending
    /// start. Serialize this transaction with the grant commit.
    fn begin_pairing(&self, start: PairingStart) -> Result<(), StoreError>;

    /// Read the sole durable pairing record, if any.
    fn pairing_record(&self) -> Result<Option<PairingRecord>, StoreError>;

    /// Compare the entire saved record with `expected` and durably replace it
    /// with `next` or delete it. A mismatch leaves it untouched and returns false.
    /// If the registry marks the target removed (a tombstone), refuse any
    /// non-deleting change.
    fn replace_pairing(
        &self,
        expected: &PairingRecord,
        next: Option<PairingRecord>,
    ) -> Result<bool, StoreError>;

    /// In one durable transaction, require this exact matched receipt to still
    /// be current and unexpired and the target not tombstoned, publish the pin
    /// where [`ClientStore::is_pinned`] reads it, and delete the receipt. If any
    /// predicate fails, return false without changing the pin or the record.
    /// `begin_pairing` and this operation must never observe half of one another.
    fn commit_pairing_grant(&self, expected: &PairingReceipt) -> Result<bool, StoreError>;

    /// Commit a grant under the same predicates as [`Self::commit_pairing_grant`].
    /// A backend that supports machine ids must publish this binding with the
    /// pin in the same transaction, leaving the new pairing unbound on `None`.
    /// Older backends can still pair; the default commits only the pin.
    fn commit_pairing_grant_with_machine_id(
        &self,
        expected: &PairingReceipt,
        _machine_id: Option<&MachineId>,
    ) -> Result<bool, StoreError> {
        self.commit_pairing_grant(expected)
    }
}
