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
    /// The target's window and the transcript the device matched.
    pub attempt: remote_pair::Attempt,
    /// Local wall-clock time at which the match was recorded.
    pub matched_at: SystemTime,
}

/// The device's saved remote pairing record for one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingRecord {
    /// Waiting for a target window. Only the creating engine may use it.
    Pending(PairingStart),
    /// A single authenticated connection won the commit claim.
    Claimed(PairingClaim),
    /// The exact claim was consumed and can never claim or resume again.
    Consumed(PairingClaim),
    /// The device matched this exact transcript; only its status can be recovered.
    Matched(PairingReceipt),
}

impl PairingRecord {
    /// The start that owns this record and identifies its storage key.
    pub fn start(&self) -> PairingStart {
        match self {
            Self::Pending(start) => *start,
            Self::Claimed(claim) | Self::Consumed(claim) => claim.start,
            Self::Matched(receipt) => receipt.start,
        }
    }
}

/// Durable state for the device (D) role only. Implement this alongside
/// [`ClientStore`] on the backend that owns peer pins. All methods run on the
/// blocking pool; reads must not return speculative or uncertain state.
///
/// When the account removes a computer, `RegistryStore::apply_registry` also
/// deletes its pairing record here, whatever state that is in.
pub trait RemotePairingStore: ClientStore {
    /// Durably replace this target's previous record (including a receipt) with
    /// this single-computer pending start. Serialize with the grant commit.
    fn begin_pairing(&self, start: PairingStart) -> Result<(), StoreError>;

    /// In one durable transaction, install the batch pending start only if its
    /// target is not pinned and has no matched receipt. If either is present,
    /// return false without changing anything. Refuse a tombstoned target with
    /// an error. Serialize with pin, receipt, and revocation changes.
    fn begin_batch_pairing(&self, start: PairingStart) -> Result<bool, StoreError>;

    /// Read the durable pairing record for this target, if any.
    fn pairing_record(&self, target: PublicKey) -> Result<Option<PairingRecord>, StoreError>;

    /// Compare the entire saved record at `expected.start().target` with
    /// `expected` and durably replace it with `next` or delete it. A mismatch
    /// leaves it untouched and returns false. Never change another target's row.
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
