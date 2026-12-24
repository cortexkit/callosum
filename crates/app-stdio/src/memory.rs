//! Everything one device keeps, in memory: its sign-in, its pins, its record
//! of sent changes and its copy of the account's device list.

use std::{
    collections::{btree_map::Entry, BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{Mutex, MutexGuard},
};

use cortexkit_fed_client::{
    control::{
        ControlCredential, ControlCredentials, ControlError, RegistryStore, RegistryUpdate,
        RegistryUpdateView,
    },
    enrollment::{enrollment_account, EnrollmentStore},
    remote_pairing::{PairingReceipt, PairingRecord, PairingStart, RemotePairingStore},
    ClientStore, CredentialStore, PeerEpoch, SendLogRow, SendLogState, SettlementTransition,
    StoreError, StoreIdentity, UnrecordedSettlement,
};
use fed_core::{
    frame::{CallFrameKind, EffectRef},
    identity::PublicKey,
    rdv::{AccountSigningKeyPin, DecimalString, LocalTombstoneRecord, RegistryChange, RegistryRow},
};

/// One device's storage for the life of the process. Nothing reaches a disk,
/// so a new process is a new device.
///
/// It holds the sign-in tokens, so it has no `Debug`.
pub struct MemoryStore {
    identity: StoreIdentity,
    state: Mutex<State>,
}

/// What the account's signed device list says about one computer.
#[derive(Debug)]
pub(crate) enum Listing {
    /// No device list has arrived for this account yet, so it says nothing.
    NotReceived,
    /// The device list has arrived and doesn't name the computer.
    Absent,
    /// The computer's current row.
    Row(Box<RegistryRow>),
}

#[derive(Default)]
struct State {
    seq: u64,
    generation: u64,
    rows: BTreeMap<u64, (String, SendLogRow)>,
    poisons: HashSet<(String, String)>,
    pins: HashSet<PublicKey>,
    pairing: HashMap<PublicKey, PairingRecord>,
    /// Each computer's removals, by their revocation number, with the lineage
    /// number that a new enrollment must exceed. `None` is a final removal.
    tombstones: HashMap<PublicKey, BTreeMap<u64, Option<u64>>>,
    /// The highest lineage number of a new enrollment after a removal.
    reenrolled: HashMap<PublicKey, u64>,
    /// The account binding under which a computer's two numbers above came.
    counted_by: HashMap<PublicKey, String>,
    registry: HashMap<(String, PublicKey), RegistryRow>,
    /// Account bindings whose device list has arrived at least once.
    listed_accounts: HashSet<String>,
    sign_in: Option<(String, AccountSigningKeyPin)>,
    pending_enrollment: Option<Vec<u8>>,
    enrollment_transition: Option<Vec<u8>>,
    uncertain_keys: BTreeSet<String>,
    next_intent_saw_predecessor_settled: Option<bool>,
}

impl State {
    fn write_row(&mut self, account: &str, row: RegistryRow) -> Result<(), StoreError> {
        let peer = row_key(&row.x25519_pubkey_hex)?;
        self.count_for(account, peer);
        if let (true, Some(lineage)) =
            (row.reenrolled_after_tombstone, &row.supersession_generation)
        {
            let lineage = number(lineage)?;
            let highest = self.reenrolled.entry(peer).or_insert(lineage);
            *highest = lineage.max(*highest);
        }
        // A late or replayed row must not bring back a removed device.
        if !self.is_removed(peer) {
            self.registry.insert((account.to_owned(), peer), row);
        }
        Ok(())
    }

    fn is_removed(&self, peer: PublicKey) -> bool {
        let reenrolled = self.reenrolled.get(&peer);
        self.tombstones.get(&peer).is_some_and(|removals| {
            removals
                .values()
                .any(|removal| removal.is_none() || reenrolled <= removal.as_ref())
        })
    }

    /// Every account counts from 1. Forget what another one counted for this
    /// computer, except a removal without a lineage number, which is final.
    fn count_for(&mut self, account: &str, peer: PublicKey) {
        let before = self.counted_by.insert(peer, account.to_owned());
        if before.is_none_or(|before| before == account) {
            return;
        }
        self.reenrolled.remove(&peer);
        if let Some(removals) = self.tombstones.get_mut(&peer) {
            removals.retain(|_, lineage| lineage.is_none());
        }
    }

    /// Take a removal in. It ends the saved pairing for good, but not the
    /// record of changes: one that is still open may have run.
    fn remove(&mut self, account: &str, record: &LocalTombstoneRecord) -> Result<(), StoreError> {
        let peer = row_key(&record.x25519_pubkey_hex)?;
        let lineage = record
            .supersession_generation
            .as_ref()
            .map(number)
            .transpose()?;
        let generation = number(&record.generation)?;
        self.count_for(account, peer);
        let removals = self.tombstones.entry(peer).or_default();
        // The service sends a removal again until it is acknowledged. The
        // person may have paired again since the first time.
        let Entry::Vacant(new) = removals.entry(generation) else {
            return Ok(());
        };
        new.insert(lineage);
        self.pins.remove(&peer);
        self.pairing.remove(&peer);
        // The row of a newer enrollment can arrive before the removal.
        if self.is_removed(peer) {
            self.registry.retain(|(_, listed), _| *listed != peer);
        }
        Ok(())
    }
}

fn number(value: &DecimalString) -> Result<u64, StoreError> {
    value
        .parse_u64()
        .map_err(|error| StoreError::Backend(Box::new(error)))
}

fn row_key(hex: &str) -> Result<PublicKey, StoreError> {
    PublicKey::from_hex(hex).map_err(|error| StoreError::Backend(Box::new(error)))
}

fn refused(reason: &str) -> StoreError {
    StoreError::Backend(reason.into())
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStore {
    /// An empty store with a fresh identity.
    pub fn new() -> Self {
        Self {
            identity: StoreIdentity {
                incarnation: uuid::Uuid::new_v4().to_string(),
                ledger_epoch: uuid::Uuid::new_v4().to_string(),
            },
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .expect("the device store's lock was poisoned")
    }

    /// Whether the last change sent before the newest one had its recorded
    /// outcome when the newest one was logged. `None` when there was none.
    pub fn next_intent_saw_predecessor_settled(&self) -> Option<bool> {
        self.state().next_intent_saw_predecessor_settled
    }

    /// Apply the contents of a device-list update under this account binding.
    /// [`RegistryStore::apply_registry`] is the way in for a live account
    /// connection, whose updates the library has verified; this is for a host
    /// that already trusts the rows it has.
    pub fn apply_registry_view(
        &self,
        account: &str,
        update: RegistryUpdateView,
    ) -> Result<(), StoreError> {
        let mut state = self.state();
        match update {
            RegistryUpdateView::Snapshot { rows, retained, .. } => {
                for row in &rows {
                    row_key(&row.x25519_pubkey_hex)?;
                }
                state
                    .registry
                    .retain(|(owner, peer), _| owner != account || retained.contains(peer));
                for row in rows {
                    state.write_row(account, row)?;
                }
                state.listed_accounts.insert(account.to_owned());
            }
            RegistryUpdateView::Delta {
                change: RegistryChange::Removed,
                row,
                ..
            } => {
                let peer = row_key(&row.x25519_pubkey_hex)?;
                state.registry.remove(&(account.to_owned(), peer));
            }
            RegistryUpdateView::Delta { row, .. } => state.write_row(account, row)?,
            RegistryUpdateView::Tombstone(record) => state.remove(account, &record)?,
        }
        Ok(())
    }

    /// Look a computer up in the account's device list.
    pub(crate) fn listing(&self, account: &str, peer: PublicKey) -> Listing {
        let state = self.state();
        if state.is_removed(peer) {
            return Listing::Absent;
        }
        match state.registry.get(&(account.to_owned(), peer)) {
            Some(row) => Listing::Row(Box::new(row.clone())),
            None if state.listed_accounts.contains(account) => Listing::Absent,
            None => Listing::NotReceived,
        }
    }

    fn settle(
        &self,
        effect: &EffectRef,
        terminal: SendLogState,
    ) -> Result<SettlementTransition, StoreError> {
        let mut state = self.state();
        let Some((_, row)) = state
            .rows
            .get_mut(&effect.seq)
            .filter(|(_, row)| row.incarnation == effect.incarnation)
        else {
            return Ok(SettlementTransition::Conflict);
        };
        match (&row.state, &terminal) {
            (SendLogState::Unsettled, _) => {
                row.state = terminal;
                Ok(SettlementTransition::Applied)
            }
            (SendLogState::NotSent, SendLogState::NotSent)
            | (SendLogState::Ambiguous, SendLogState::Ambiguous) => {
                Ok(SettlementTransition::AlreadyTerminal)
            }
            (
                SendLogState::Recorded { kind, body, binary },
                SendLogState::Recorded {
                    kind: other_kind,
                    body: other_body,
                    binary: other_binary,
                },
            ) if (kind, body, binary) == (other_kind, other_body, other_binary) => {
                Ok(SettlementTransition::AlreadyTerminal)
            }
            _ => Ok(SettlementTransition::Conflict),
        }
    }
}

fn effect_ref(row: &SendLogRow) -> EffectRef {
    EffectRef {
        incarnation: row.incarnation.clone(),
        seq: row.seq,
    }
}

impl ClientStore for MemoryStore {
    fn local_identity(&self) -> Result<StoreIdentity, StoreError> {
        Ok(self.identity.clone())
    }

    fn next_sequence(&self) -> Result<u64, StoreError> {
        let mut state = self.state();
        state.seq += 1;
        Ok(state.seq)
    }

    fn next_catalog_generation(&self) -> Result<u64, StoreError> {
        let mut state = self.state();
        state.generation += 1;
        Ok(state.generation)
    }

    fn record_intent(
        &self,
        peer: &PeerEpoch,
        effect: &EffectRef,
        _: &str,
        _: &str,
    ) -> Result<(), StoreError> {
        let mut state = self.state();
        if state.rows.contains_key(&effect.seq) || effect.incarnation != self.identity.incarnation {
            return Err(refused("the change isn't a new one of this device"));
        }
        state.next_intent_saw_predecessor_settled = state
            .rows
            .values()
            .rev()
            .find(|(fp, _)| *fp == peer.fingerprint)
            .map(|(_, row)| matches!(row.state, SendLogState::Recorded { .. }));
        state.rows.insert(
            effect.seq,
            (
                peer.fingerprint.clone(),
                SendLogRow {
                    incarnation: effect.incarnation.clone(),
                    seq: effect.seq,
                    peer_incarnation: Some(peer.incarnation.clone()),
                    peer_ledger_epoch: Some(peer.ledger_epoch.clone()),
                    state: SendLogState::Unsettled,
                },
            ),
        );
        Ok(())
    }

    fn effect(&self, effect: &EffectRef) -> Result<Option<SendLogRow>, StoreError> {
        Ok(self
            .state()
            .rows
            .get(&effect.seq)
            .filter(|(_, row)| row.incarnation == effect.incarnation)
            .map(|(_, row)| row.clone()))
    }

    fn unsettled(&self, peer: &str) -> Result<Vec<SendLogRow>, StoreError> {
        Ok(self
            .state()
            .rows
            .values()
            .filter(|(fp, row)| fp == peer && matches!(row.state, SendLogState::Unsettled))
            .map(|(_, row)| row.clone())
            .collect())
    }

    fn has_unsettled(&self, peer: &str) -> Result<bool, StoreError> {
        Ok(!self.unsettled(peer)?.is_empty())
    }

    fn recorded_sentinel(&self, peer: &str, epoch: &str) -> Result<Option<EffectRef>, StoreError> {
        Ok(self
            .state()
            .rows
            .values()
            .rev()
            .find(|(fp, row)| {
                fp == peer
                    && row.peer_ledger_epoch.as_deref() == Some(epoch)
                    && matches!(row.state, SendLogState::Recorded { .. })
            })
            .map(|(_, row)| effect_ref(row)))
    }

    fn settle_recorded(
        &self,
        effect: &EffectRef,
        kind: CallFrameKind,
        body: &[u8],
        binary: bool,
    ) -> Result<SettlementTransition, StoreError> {
        self.settle(
            effect,
            SendLogState::Recorded {
                kind: Some(kind.as_str().into()),
                body: Some(body.to_vec()),
                binary,
            },
        )
    }

    fn settle_without_outcome(
        &self,
        effect: &EffectRef,
        state: UnrecordedSettlement,
    ) -> Result<SettlementTransition, StoreError> {
        self.settle(
            effect,
            match state {
                UnrecordedSettlement::NotSent => SendLogState::NotSent,
                UnrecordedSettlement::Ambiguous => SendLogState::Ambiguous,
            },
        )
    }

    fn poison_epoch(&self, peer: &str, epoch: &str, _: &str) -> Result<(), StoreError> {
        self.state().poisons.insert((peer.into(), epoch.into()));
        Ok(())
    }

    fn is_epoch_poisoned(&self, peer: &str, epoch: &str) -> Result<bool, StoreError> {
        Ok(self.state().poisons.contains(&(peer.into(), epoch.into())))
    }

    fn settled_watermark(&self, peer: &str) -> Result<Option<EffectRef>, StoreError> {
        Ok(self
            .state()
            .rows
            .values()
            .filter(|(fp, _)| fp == peer)
            .take_while(|(_, row)| !matches!(row.state, SendLogState::Unsettled))
            .last()
            .map(|(_, row)| effect_ref(row)))
    }

    fn is_pinned(&self, peer: PublicKey) -> Result<bool, StoreError> {
        Ok(self.state().pins.contains(&peer))
    }

    fn is_tombstoned(&self, peer: PublicKey) -> Result<bool, StoreError> {
        Ok(self.state().is_removed(peer))
    }

    fn pin_peer(&self, peer: PublicKey) -> Result<(), StoreError> {
        let mut state = self.state();
        if state.is_removed(peer) {
            return Err(refused("the account removed this device"));
        }
        state.pins.insert(peer);
        Ok(())
    }
}

impl RemotePairingStore for MemoryStore {
    fn begin_pairing(&self, start: PairingStart) -> Result<(), StoreError> {
        let mut state = self.state();
        if state.is_removed(start.target) {
            return Err(refused("the account removed this computer"));
        }
        state
            .pairing
            .insert(start.target, PairingRecord::Pending(start));
        Ok(())
    }

    fn begin_batch_pairing(&self, start: PairingStart) -> Result<bool, StoreError> {
        let mut state = self.state();
        if state.is_removed(start.target) {
            return Err(refused("the account removed this computer"));
        }
        if state.pins.contains(&start.target)
            || matches!(
                state.pairing.get(&start.target),
                Some(PairingRecord::Matched(_))
            )
        {
            return Ok(false);
        }
        state
            .pairing
            .insert(start.target, PairingRecord::Pending(start));
        Ok(true)
    }

    fn pairing_record(&self, target: PublicKey) -> Result<Option<PairingRecord>, StoreError> {
        Ok(self.state().pairing.get(&target).cloned())
    }

    fn replace_pairing(
        &self,
        expected: &PairingRecord,
        next: Option<PairingRecord>,
    ) -> Result<bool, StoreError> {
        let mut state = self.state();
        let target = expected.start().target;
        if state.pairing.get(&target) != Some(expected) {
            return Ok(false);
        }
        if let Some(next) = next {
            if next.start().target != target || state.is_removed(target) {
                return Err(refused("this pairing record can't be replaced"));
            }
            state.pairing.insert(target, next);
        } else {
            state.pairing.remove(&target);
        }
        Ok(true)
    }

    fn commit_pairing_grant(&self, expected: &PairingReceipt) -> Result<bool, StoreError> {
        let mut state = self.state();
        if state.pairing.get(&expected.start.target) != Some(&PairingRecord::Matched(*expected))
            || !expected.is_unexpired()
            || state.is_removed(expected.start.target)
        {
            return Ok(false);
        }
        state.pins.insert(expected.start.target);
        state.pairing.remove(&expected.start.target);
        Ok(true)
    }
}

impl RegistryStore for MemoryStore {
    fn apply_registry(
        &self,
        account: &str,
        _: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), StoreError> {
        self.apply_registry_view(account, update.into_view())
    }

    fn registry_row(
        &self,
        account: &str,
        peer: PublicKey,
    ) -> Result<Option<RegistryRow>, StoreError> {
        Ok(self
            .state()
            .registry
            .get(&(account.to_owned(), peer))
            .cloned())
    }
}

impl CredentialStore for MemoryStore {
    fn renewal_blocked(&self) -> Result<bool, StoreError> {
        Ok(self.state().pending_enrollment.is_some())
    }

    fn renewal_token(&self) -> Result<String, StoreError> {
        self.state()
            .sign_in
            .as_ref()
            .map(|(token, _)| token.clone())
            .ok_or_else(|| refused("this device hasn't joined an account"))
    }

    fn account_pin(&self) -> Result<Option<(String, AccountSigningKeyPin)>, StoreError> {
        self.state()
            .sign_in
            .as_ref()
            .map(|(token, pin)| {
                let account = enrollment_account(token)
                    .map_err(|_| refused("the device token names no account"))?;
                Ok((account, pin.clone()))
            })
            .transpose()
    }

    fn publish_sign_in(&self, token: String, pin: AccountSigningKeyPin) -> Result<(), StoreError> {
        self.state().sign_in = Some((token, pin));
        Ok(())
    }

    fn renew(&self, expected: &str, replacement: String) -> Result<bool, StoreError> {
        match &mut self.state().sign_in {
            Some((token, _)) if token == expected => {
                *token = replacement;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn persist_renewal(&self) -> Result<(), StoreError> {
        // `renew` can't fail halfway in memory, so nothing is ever left over.
        Ok(())
    }
}

impl ControlCredentials for MemoryStore {
    fn credential(&self) -> Result<ControlCredential, ControlError> {
        self.state()
            .sign_in
            .as_ref()
            .map(|(token, pin)| ControlCredential {
                device_token: token.clone(),
                account_signing_key: pin.clone(),
            })
            .ok_or(ControlError::NotEnrolled)
    }
}

impl EnrollmentStore for MemoryStore {
    fn read_pending(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.state().pending_enrollment.clone())
    }

    fn write_pending(&self, bytes: &[u8]) -> Result<(), StoreError> {
        self.state().pending_enrollment = Some(bytes.to_vec());
        Ok(())
    }

    fn delete_pending(&self) -> Result<(), StoreError> {
        self.state().pending_enrollment = None;
        Ok(())
    }

    fn read_transition(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.state().enrollment_transition.clone())
    }

    fn write_transition(&self, bytes: &[u8]) -> Result<(), StoreError> {
        self.state().enrollment_transition = Some(bytes.to_vec());
        Ok(())
    }

    fn delete_transition(&self) -> Result<(), StoreError> {
        self.state().enrollment_transition = None;
        Ok(())
    }

    fn mark_enrollment_submission(&self, public_hex: &str) -> Result<(), StoreError> {
        self.state().uncertain_keys.insert(public_hex.to_owned());
        Ok(())
    }

    fn clear_enrollment_submission(&self, public_hex: &str) -> Result<(), StoreError> {
        self.state().uncertain_keys.remove(public_hex);
        Ok(())
    }

    fn uncertain_enrollment_keys(&self) -> Result<Vec<String>, StoreError> {
        Ok(self.state().uncertain_keys.iter().cloned().collect())
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod tests;
