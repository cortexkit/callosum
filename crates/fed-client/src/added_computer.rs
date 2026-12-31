//! Save a phone's pairing from the one-code add-computer exchange.
//!
//! The new computer answers nobody, including this phone, until the person
//! presses **Continue** on it. Treat it as waiting for Continue when the app
//! added it itself, the account service lists the addition as `joined`, and
//! the app has never established a session with it. Ordinary reconnecting
//! links already treat no answer as temporary and keep trying; don't remove
//! the pin or ask the person to pair again just because it looks offline.
//!
//! If the addition is taken back and the account sends a tombstone, the
//! control connection uses [`RegistryStore::apply_registry`](crate::control::RegistryStore::apply_registry)
//! to remove the saved key. That call does not settle an app proof: finish
//! the outstanding proof as part of the approval attempt, not registry updates.

use std::{error::Error, fmt, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_add_computer::{Proof, StoredApproval};
use fed_core::{identity::PublicKey, pairing::ProofFrameError};
use tokio::task::{spawn_blocking, JoinError};

use crate::{
    proof::{
        make_pairing_proof_with, AppProof, PairingProof, PairingProofOutcome, ProofChallenge,
        ProofError, ProofSettlement,
    },
    ClientStore, MachineId, StoreError,
};

/// Leave room in the sealed approval for all 50 computers, even if every
/// display name uses 64 bytes that need escaping in JSON.
const PROOF_JSON_LIMIT: usize = 10 * 1024;

/// A proof to include in the exchange's approval message and the duty to
/// report what became of it.
/// Dropping it reports the outcome known at that point.
pub struct PreparedProof {
    proof: Proof,
    computer: PublicKey,
    settlement: ProofSettlement,
}

impl PreparedProof {
    /// Clone this into [`Approval::proof`](cortexkit_add_computer::Approval::proof).
    /// Keep the handle with the same exchange until it ends.
    pub fn proof(&self) -> &Proof {
        &self.proof
    }

    /// Mark the proof's outcome as unknown on drop. Call only after a valid
    /// stored receipt, just before sending the approval to the account service.
    /// The request may succeed even if its answer is lost. Keep the handle if
    /// the app is retrying the same approval.
    pub fn awaiting_account(&mut self) {
        self.settlement.sending();
    }

    /// Finish without using this proof, for example after the person says no,
    /// the exchange ends without a valid stored receipt, or the account service
    /// definitively rejects the approval. Before [`Self::awaiting_account`],
    /// dropping the handle does the same without waiting for the app.
    pub async fn not_used(self) {
        self.settlement.settle(PairingProofOutcome::NotUsed).await;
    }
}

/// Start proving that the app is a genuine release build while the person
/// reads the question. Use the authenticated computer key returned by
/// [`Approver::read`](cortexkit_add_computer::Approver::read) and the bytes from
/// [`AwaitPerson::proof_challenge`](cortexkit_add_computer::AwaitPerson::proof_challenge).
/// Poll this alongside the prompt, for example in its own task. A missing,
/// unusable or late proof is `None`, not an approval error. The app has up to
/// 15 seconds, as in QR pairing; if the caller stops waiting, a proof returned
/// later is still reported as not used. A proof larger than 10 KiB in JSON is
/// not used either, so it cannot make a full approval too large to send.
pub async fn prepare_proof(
    computer: PublicKey,
    challenge: [u8; 32],
    hook: Arc<dyn AppProof>,
) -> Option<PreparedProof> {
    let (proof, settlement) = make_pairing_proof_with(
        &hook,
        computer,
        ProofChallenge::add_computer(challenge),
        None,
        encode_proof,
    )
    .await?;
    Some(PreparedProof {
        proof,
        computer,
        settlement,
    })
}

fn encode_proof(proof: PairingProof) -> Result<Proof, ProofError> {
    // Apply the shared pairing proof checks before encoding for the exchange.
    proof.frame()?;
    let encoded = match proof {
        PairingProof::AppAttest {
            key_id,
            attestation,
        } => Proof::AppAttest {
            key_id: URL_SAFE_NO_PAD.encode(key_id),
            attestation: URL_SAFE_NO_PAD.encode(attestation),
        },
        PairingProof::AndroidKey { chain } => Proof::AndroidKeyAttestation {
            chain: chain
                .into_iter()
                .map(|cert| URL_SAFE_NO_PAD.encode(cert))
                .collect(),
        },
    };
    if serde_json::to_vec(&encoded)?.len() > PROOF_JSON_LIMIT {
        return Err(ProofFrameError::TooLong.into());
    }
    Ok(encoded)
}

/// The computer saved from the authenticated exchange, not from the service's list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedComputer {
    /// The static key that was pinned.
    pub key: PublicKey,
    /// The display name the computer gave in the exchange.
    pub name: String,
    /// The machine ID the computer gave in the exchange.
    pub machine_id: MachineId,
}

/// Why an acknowledged pairing could not be saved.
#[derive(Debug)]
#[non_exhaustive]
pub enum SaveError {
    /// The computer's key is invalid.
    InvalidKey,
    /// The computer's key is this device's own key.
    OwnKey,
    /// The machine ID is invalid.
    InvalidMachineId,
    /// The account has removed the computer.
    Removed,
    /// The store couldn't read the removal state or save the pin.
    Store(StoreError),
    /// A task reading or saving the pairing could not complete.
    Task(JoinError),
}

impl fmt::Display for SaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("invalid computer key"),
            Self::OwnKey => f.write_str("cannot pair with this device"),
            Self::InvalidMachineId => f.write_str("invalid computer machine ID"),
            Self::Removed => f.write_str("the account removed this computer"),
            Self::Store(error) => write!(f, "could not store the pairing: {error}"),
            Self::Task(error) => write!(f, "could not finish saving the pairing: {error}"),
        }
    }
}

impl Error for SaveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Task(error) => Some(error),
            _ => None,
        }
    }
}

/// Call only after the account service has accepted the approval. Pass this
/// device's static public key and the proof handle from this exchange, if any.
/// A stored receipt alone does not mean the service accepted the approval.
///
/// It is safe to repeat the save with the same receipt and no proof handle.
/// Do not use an old approval to restore a pairing the account has removed.
/// Once started, saving and settling finish even if the caller stops waiting.
/// As in QR pairing, settlement precedes the pin write so a session cannot
/// start before the app has installed its proof key. A failure writing the pin
/// does not undo that settlement.
pub async fn save<S: ClientStore>(
    stored: &StoredApproval,
    local_key: PublicKey,
    store: Arc<S>,
    proof: Option<PreparedProof>,
) -> Result<AddedComputer, SaveError> {
    let computer = AddedComputer::from_approval(stored).and_then(|computer| {
        if computer.key == local_key {
            Err(SaveError::OwnKey)
        } else {
            Ok(computer)
        }
    });
    // A prepared key that wasn't included in this approval must not become
    // the session key for it.
    let matches = proof.as_ref().is_some_and(|prepared| {
        computer
            .as_ref()
            .is_ok_and(|computer| computer.key == prepared.computer)
            && stored.approval().proof.as_ref() == Some(prepared.proof())
    });
    tokio::spawn(async move {
        let checked = match computer {
            Ok(computer) => check_pin(&store, computer.key)
                .await
                .map(|pinned| (computer, pinned)),
            Err(error) => Err(error),
        };
        if let Some(prepared) = proof {
            if matches && checked.is_ok() {
                prepared
                    .settlement
                    .settle(PairingProofOutcome::Accepted)
                    .await;
            } else {
                prepared.not_used().await;
            }
        }
        let (computer, already_pinned) = checked?;
        if !already_pinned {
            pin(store, computer.key).await?;
        }
        Ok(computer)
    })
    .await
    .map_err(SaveError::Task)?
}

/// [`save`] for an app that was closed since the exchange. The service can
/// accept an approval minutes after the person gave it, so an app keeps
/// [`AddedComputer::from_approval`] in its own protected storage, together
/// with the name of the proof's key.
///
/// Call only after the account service has accepted that approval, and only
/// with values kept from a stored receipt. The proof's handle ended with the
/// app, so first settle the kept key as accepted in the app's own key store:
/// a session can start as soon as this call has pinned the computer.
///
/// It is safe to repeat. A computer that the account has removed since is
/// refused, as in [`save`].
pub async fn save_kept<S: ClientStore>(
    computer: AddedComputer,
    local_key: PublicKey,
    store: Arc<S>,
) -> Result<AddedComputer, SaveError> {
    if computer.key == local_key {
        return Err(SaveError::OwnKey);
    }
    if !check_pin(&store, computer.key).await? {
        pin(store, computer.key).await?;
    }
    Ok(computer)
}

impl AddedComputer {
    /// What the new computer said about itself in the exchange. Keep it only
    /// from an approval with a stored receipt.
    pub fn from_approval(stored: &StoredApproval) -> Result<Self, SaveError> {
        let about = stored.about();
        let key = PublicKey::from_hex(&about.device_key).map_err(|_| SaveError::InvalidKey)?;
        let mut machine_id = MachineId::default();
        hex::decode_to_slice(&about.machine_id, &mut machine_id)
            .map_err(|_| SaveError::InvalidMachineId)?;
        Ok(Self {
            key,
            name: about.name.clone(),
            machine_id,
        })
    }
}

async fn pin<S: ClientStore>(store: Arc<S>, key: PublicKey) -> Result<(), SaveError> {
    spawn_blocking(move || store.pin_peer(key))
        .await
        .map_err(SaveError::Task)?
        .map_err(SaveError::Store)
}

async fn check_pin<S: ClientStore>(store: &Arc<S>, key: PublicKey) -> Result<bool, SaveError> {
    let store = Arc::clone(store);
    spawn_blocking(move || {
        if store.is_tombstoned(key).map_err(SaveError::Store)? {
            return Err(SaveError::Removed);
        }
        store.is_pinned(key).map_err(SaveError::Store)
    })
    .await
    .map_err(SaveError::Task)?
}
