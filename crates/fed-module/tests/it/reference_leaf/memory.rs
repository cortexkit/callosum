use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Mutex,
};

use cortexkit_fed_client::{
    control::{RegistryStore, RegistryUpdate},
    remote_pairing::{PairingReceipt, PairingRecord, PairingStart, RemotePairingStore},
    ClientStore, PeerEpoch, SendLogRow, SendLogState, SettlementTransition, StoreError,
    StoreIdentity, UnrecordedSettlement,
};
use fed_core::{
    frame::{CallFrameKind, EffectRef},
    identity::PublicKey,
    rdv::RegistryRow,
};

pub(super) struct MemoryStore {
    identity: StoreIdentity,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    seq: u64,
    generation: u64,
    rows: BTreeMap<u64, (String, SendLogRow)>,
    poisons: HashSet<(String, String)>,
    pins: HashSet<PublicKey>,
    pairing: HashMap<PublicKey, PairingRecord>,
    registry: HashMap<(String, PublicKey), RegistryRow>,
    next_intent_saw_predecessor_settled: Option<bool>,
}

impl MemoryStore {
    pub(super) fn new() -> Self {
        Self {
            identity: StoreIdentity {
                incarnation: uuid::Uuid::new_v4().to_string(),
                ledger_epoch: uuid::Uuid::new_v4().to_string(),
            },
            state: Mutex::default(),
        }
    }

    pub(super) fn seed_batch(&self, confirmer: PublicKey, account: &str, target: RegistryRow) {
        let mut state = self.state.lock().unwrap();
        state.pins.insert(confirmer);
        let key = PublicKey::from_hex(&target.x25519_pubkey_hex).unwrap();
        state.registry.insert((account.to_owned(), key), target);
    }

    pub(super) fn next_intent_saw_predecessor_settled(&self) -> Option<bool> {
        self.state
            .lock()
            .unwrap()
            .next_intent_saw_predecessor_settled
    }

    fn settle(
        &self,
        effect: &EffectRef,
        terminal: SendLogState,
    ) -> Result<SettlementTransition, StoreError> {
        let mut state = self.state.lock().unwrap();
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
        let mut state = self.state.lock().unwrap();
        state.seq += 1;
        Ok(state.seq)
    }

    fn next_catalog_generation(&self) -> Result<u64, StoreError> {
        let mut state = self.state.lock().unwrap();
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
        let mut state = self.state.lock().unwrap();
        state.next_intent_saw_predecessor_settled = state
            .rows
            .values()
            .rev()
            .find(|(fp, _)| *fp == peer.fingerprint)
            .map(|(_, row)| matches!(row.state, SendLogState::Recorded { .. }));
        assert!(!state.rows.contains_key(&effect.seq));
        assert_eq!(effect.incarnation, self.identity.incarnation);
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
            .state
            .lock()
            .unwrap()
            .rows
            .get(&effect.seq)
            .filter(|(_, row)| row.incarnation == effect.incarnation)
            .map(|(_, row)| row.clone()))
    }

    fn unsettled(&self, peer: &str) -> Result<Vec<SendLogRow>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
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
            .state
            .lock()
            .unwrap()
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
        self.state
            .lock()
            .unwrap()
            .poisons
            .insert((peer.into(), epoch.into()));
        Ok(())
    }

    fn is_epoch_poisoned(&self, peer: &str, epoch: &str) -> Result<bool, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .poisons
            .contains(&(peer.into(), epoch.into())))
    }

    fn settled_watermark(&self, peer: &str) -> Result<Option<EffectRef>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rows
            .values()
            .filter(|(fp, _)| fp == peer)
            .take_while(|(_, row)| !matches!(row.state, SendLogState::Unsettled))
            .last()
            .map(|(_, row)| effect_ref(row)))
    }

    fn is_pinned(&self, peer: PublicKey) -> Result<bool, StoreError> {
        Ok(self.state.lock().unwrap().pins.contains(&peer))
    }

    fn is_tombstoned(&self, _: PublicKey) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn pin_peer(&self, _: PublicKey) -> Result<(), StoreError> {
        Err(StoreError::Unsupported)
    }
}

impl RemotePairingStore for MemoryStore {
    fn begin_pairing(&self, start: PairingStart) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap()
            .pairing
            .insert(start.target, PairingRecord::Pending(start));
        Ok(())
    }

    fn begin_batch_pairing(&self, start: PairingStart) -> Result<bool, StoreError> {
        let mut state = self.state.lock().unwrap();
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
        Ok(self.state.lock().unwrap().pairing.get(&target).cloned())
    }

    fn replace_pairing(
        &self,
        expected: &PairingRecord,
        next: Option<PairingRecord>,
    ) -> Result<bool, StoreError> {
        let mut state = self.state.lock().unwrap();
        let target = expected.start().target;
        if state.pairing.get(&target) != Some(expected) {
            return Ok(false);
        }
        if let Some(next) = next {
            assert_eq!(next.start().target, target);
            state.pairing.insert(target, next);
        } else {
            state.pairing.remove(&target);
        }
        Ok(true)
    }

    fn commit_pairing_grant(&self, expected: &PairingReceipt) -> Result<bool, StoreError> {
        let mut state = self.state.lock().unwrap();
        if state.pairing.get(&expected.start.target) != Some(&PairingRecord::Matched(*expected))
            || !expected.is_unexpired()
        {
            return Ok(false);
        }
        state.pins.insert(expected.start.target);
        state.pairing.remove(&expected.start.target);
        Ok(true)
    }
}

impl RegistryStore for MemoryStore {
    fn apply_registry(&self, _: &str, _: PublicKey, _: RegistryUpdate) -> Result<(), StoreError> {
        Err(StoreError::Unsupported)
    }

    fn registry_row(
        &self,
        account: &str,
        peer: PublicKey,
    ) -> Result<Option<RegistryRow>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .registry
            .get(&(account.to_owned(), peer))
            .cloned())
    }
}
