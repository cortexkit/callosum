//! The hook through which an app proves that it is a genuine release build.
//!
//! A computer offers some actions only to a phone with this proof. The library
//! decides when a proof is due, computes what it must cover, and builds and
//! sends the frame. The app only makes the key and signs.

use std::{error::Error, fmt::Display, sync::Arc, time::Duration};

use async_trait::async_trait;
use fed_core::identity::PublicKey;
pub use fed_core::pairing::{PairingProof, ProofChallenge, SessionProof};
use tokio::{
    runtime::Handle,
    sync::oneshot,
    time::{timeout, timeout_at, Instant},
};
use tokio_util::task::AbortOnDropHandle;

/// At pairing the app makes a new key, which can take seconds on a slow phone
/// and may need the network.
const PAIRING_PROOF_LIMIT: Duration = Duration::from_secs(15);

/// Every connection waits for this proof, so it must not take longer.
const SESSION_PROOF_LIMIT: Duration = Duration::from_secs(2);

/// Why a proof couldn't be made. It is only logged, so it must not contain
/// keys or proofs.
pub type ProofError = Box<dyn Error + Send + Sync>;

/// What became of a proof that the app made for a pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingProofOutcome {
    /// The pairing that carried this proof succeeded. Keep the key for this
    /// computer, in place of an older one; it signs the sessions. The computer
    /// doesn't say whether it also accepted the proof.
    Accepted,
    /// The pairing ended without a grant. The key can be deleted.
    Refused,
    /// The proof was sent, but the attempt ended without a result. The computer
    /// may have granted. Keep the key beside an older one for this computer
    /// until a pairing or [`RemotePairing::status`](crate::remote_pairing::RemotePairing::status)
    /// gives a result.
    Unknown,
    /// This key will never be used, and can be deleted. The proof came too late,
    /// was too long, or the attempt ended without using it. In a pairing by QR
    /// code this includes not confirming the grant. When adding a computer it
    /// includes an exchange that ended without a valid stored receipt.
    NotUsed,
}

/// Makes the proofs of a phone app. One hook serves all of an app's computers.
///
/// Each method gets the static key of the computer that will read the proof, in
/// a remote pairing the computer being paired and not the one that confirms.
///
/// The [`ProofChallenge`] holds one 32-byte value and its hash, and each
/// platform needs exactly one of them:
///
/// - **App Attest** takes [`ProofChallenge::client_data_hash`]. It is hashed
///   twice already; pass it to `attestKey` or `generateAssertion` as it is.
/// - **Android** takes [`ProofChallenge::as_bytes`], hashed once. At pairing it
///   is the attestation challenge of the new key. In a session it is the
///   message for `SHA256withECDSA`, which does the second hash itself.
///
/// Without a proof everything still works, except the actions that need it.
#[async_trait]
pub trait AppProof: Send + Sync {
    /// Make a new key for this computer and prove where it lives. The library
    /// waits 15 s at most, less when the pairing itself ends earlier, and then
    /// goes on without a proof. The call isn't cancelled then: a proof that
    /// comes later is reported as [`PairingProofOutcome::NotUsed`].
    ///
    /// Save the key before returning, and keep an older key for this computer
    /// until the new one is accepted. QR pairing shows the confirmation words
    /// after this call; when adding a computer the call can run while the person
    /// reads the question. Return `None` when the app has no proof to offer.
    async fn pairing_proof(
        &self,
        computer: PublicKey,
        challenge: ProofChallenge,
    ) -> Result<Option<PairingProof>, ProofError>;

    /// Called exactly once for each proof that [`Self::pairing_proof`] returned.
    /// `challenge` is the one that the proof was made for. It tells two attempts
    /// with the same computer apart: the news about the first can come after the
    /// second has made its key.
    ///
    /// The pairing waits for this call before it saves the computer and reports
    /// success, so the key is in place when the first session asks for it.
    async fn pairing_proof_settled(
        &self,
        computer: PublicKey,
        challenge: ProofChallenge,
        outcome: PairingProofOutcome,
    );

    /// Sign for one new session with the key that was accepted at this
    /// computer's pairing. The library waits 2 s at most, then drops the call,
    /// and the session goes on without the proof. Return `None` when there's no
    /// key for this computer.
    async fn session_proof(
        &self,
        computer: PublicKey,
        challenge: ProofChallenge,
    ) -> Result<Option<SessionProof>, ProofError>;
}

/// The duty to tell the app what became of its proof. Dropping it, as a
/// cancelled pairing does, reports what is known by then.
pub(crate) struct ProofSettlement {
    runtime: Handle,
    hook: Option<Arc<dyn AppProof>>,
    computer: PublicKey,
    challenge: ProofChallenge,
    if_dropped: PairingProofOutcome,
}

impl ProofSettlement {
    fn new(hook: Arc<dyn AppProof>, computer: PublicKey, challenge: ProofChallenge) -> Self {
        Self {
            runtime: Handle::current(),
            hook: Some(hook),
            computer,
            challenge,
            if_dropped: PairingProofOutcome::NotUsed,
        }
    }

    /// Call before the first byte is written. From then on only a result can
    /// tell whether the computer has the proof.
    pub(crate) fn sending(&mut self) {
        self.if_dropped = PairingProofOutcome::Unknown;
    }

    /// Call when a grant still needs the person's confirmation. If the app
    /// gives up now, nothing is saved, so the key has no use.
    pub(crate) fn unconfirmed(&mut self) {
        self.if_dropped = PairingProofOutcome::NotUsed;
    }

    /// Tell the app and wait until it has finished. The app finishes even if
    /// the waiting pairing is cancelled.
    pub(crate) async fn settle(mut self, outcome: PairingProofOutcome) {
        if let Some(hook) = self.hook.take() {
            let (computer, challenge) = (self.computer, self.challenge);
            let told = self.runtime.spawn(async move {
                hook.pairing_proof_settled(computer, challenge, outcome)
                    .await;
            });
            if told.await.is_err() {
                tracing::warn!(target: "fed_client", peer_id = %computer.fingerprint(), "the app failed while it handled the result of its proof");
            }
        }
    }
}

impl Drop for ProofSettlement {
    fn drop(&mut self) {
        let Some(hook) = self.hook.take() else {
            return;
        };
        let (computer, challenge, outcome) = (self.computer, self.challenge, self.if_dropped);
        self.runtime.spawn(async move {
            hook.pairing_proof_settled(computer, challenge, outcome)
                .await;
        });
    }
}

/// Ask the app for its pairing proof, until `deadline` at the latest. Returns
/// the frame to send and the duty to report its fate.
///
/// The app runs in its own task, because dropping its call halfway could leave
/// a new key that nobody knows about. A late proof is settled as not used.
pub(crate) async fn make_pairing_proof(
    hook: &Arc<dyn AppProof>,
    computer: PublicKey,
    challenge: ProofChallenge,
    deadline: Instant,
) -> Option<(Vec<u8>, ProofSettlement)> {
    make_pairing_proof_with(hook, computer, challenge, Some(deadline), |proof| {
        proof.frame()
    })
    .await
}

/// Share the pairing timeout and settlement across the two proof encodings.
pub(crate) async fn make_pairing_proof_with<T: Send + 'static, E: Display + Send + 'static>(
    hook: &Arc<dyn AppProof>,
    computer: PublicKey,
    challenge: ProofChallenge,
    deadline: Option<Instant>,
    encode: impl FnOnce(PairingProof) -> Result<T, E> + Send + 'static,
) -> Option<(T, ProofSettlement)> {
    let limit = Instant::now() + PAIRING_PROOF_LIMIT;
    let limit = deadline.map_or(limit, |deadline| deadline.min(limit));
    let hook = Arc::clone(hook);
    let fingerprint = computer.fingerprint();
    let (answer, answered) = oneshot::channel();
    tokio::spawn(async move {
        let fingerprint = computer.fingerprint();
        let proof = match hook.pairing_proof(computer, challenge).await {
            Ok(Some(proof)) => proof,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(target: "fed_client", peer_id = %fingerprint, %error, "the app couldn't make its pairing proof; pairing without it");
                return;
            }
        };
        let settlement = ProofSettlement::new(hook, computer, challenge);
        match encode(proof) {
            // If nobody waits any more, the returned settlement is dropped here.
            Ok(frame) => drop(answer.send((frame, settlement))),
            Err(error) => {
                tracing::warn!(target: "fed_client", peer_id = %fingerprint, %error, "the app's pairing proof can't be sent; pairing without it");
                settlement.settle(PairingProofOutcome::NotUsed).await;
            }
        }
    });
    match timeout_at(limit, answered).await {
        Ok(proof) => proof.ok(),
        Err(_) => {
            tracing::warn!(target: "fed_client", peer_id = %fingerprint, "the app's pairing proof took too long; pairing without it");
            None
        }
    }
}

/// Ask the app for its proof of one session and return the frame to send. The
/// call runs in its own task, so that a panic in the app costs only the proof.
/// It ends when its time is over.
pub(crate) async fn make_session_proof(
    hook: &Arc<dyn AppProof>,
    computer: PublicKey,
    challenge: ProofChallenge,
) -> Option<Vec<u8>> {
    let hook = Arc::clone(hook);
    let call = AbortOnDropHandle::new(tokio::spawn(async move {
        hook.session_proof(computer, challenge).await
    }));
    let reason = match timeout(SESSION_PROOF_LIMIT, call).await {
        Ok(Ok(Ok(None))) => return None,
        Ok(Ok(Ok(Some(proof)))) => match proof.frame() {
            Ok(frame) => return Some(frame),
            Err(error) => error.to_string(),
        },
        Ok(Ok(Err(error))) => error.to_string(),
        Ok(Err(_)) => "the app failed".to_owned(),
        Err(_) => "it took too long".to_owned(),
    };
    tracing::warn!(target: "fed_client", peer_id = %computer.fingerprint(), detail = %reason, "no proof of the genuine app for this session");
    None
}
