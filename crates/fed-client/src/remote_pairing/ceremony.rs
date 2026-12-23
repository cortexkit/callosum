use std::future::ready;

use fed_core::{
    cpair::MachineId,
    remote_pair::{self, ByeCode, Exchange, Frame, Outcome},
};
use tokio::time::sleep_until;

use super::{batch::BatchChild, connect::LegResult, wire::Wire, *};
use crate::proof::{make_pairing_proof, PairingProofOutcome, ProofChallenge, ProofSettlement};

struct Closed {
    reason: PairingFailure,
    discard_receipt: bool,
}

impl Closed {
    fn before_match_write(mut self) -> Self {
        self.discard_receipt = true;
        self
    }
}

struct Completed {
    wire: Wire,
    claim: PairingClaim,
    transcript: Hash,
}

impl From<PairingFailure> for Closed {
    fn from(reason: PairingFailure) -> Self {
        Self {
            reason,
            discard_receipt: false,
        }
    }
}

impl<S: RemotePairingStore> Context<S> {
    /// Run one start to its terminal state (see [`PairingState`] for which
    /// one applies when).
    pub(super) async fn drive(
        self: &Arc<Self>,
        active: &Arc<Active>,
        target: PairingTarget,
        incoming: mpsc::Receiver<LegResult>,
        batch: Option<&BatchChild>,
    ) -> PairingState {
        let mut matched = None;
        let mut settlement = None;
        let result = tokio::select! {
            biased;
            () = self.work.stopping() => None,
            () = active.cancel.cancelled() => None,
            () = sleep_until(active.deadline) => Some(Err(PairingFailure::Expired.into())),
            result = self.ceremony(active, &target, incoming, &mut matched, &mut settlement, batch) => Some(result),
        };
        // Before the pin: once the target is pinned, a session can start and ask
        // the app for the key that this pairing's proof was made with.
        if let Some(settlement) = settlement {
            settlement
                .settle(match &result {
                    Some(Ok(_)) => PairingProofOutcome::Accepted,
                    // The target can grant only after this device's match.
                    _ if matched.is_none() => PairingProofOutcome::Refused,
                    Some(Err(closed)) if closed.discard_receipt => PairingProofOutcome::Refused,
                    _ => PairingProofOutcome::Unknown,
                })
                .await;
        }
        // After a recorded match the receipt stays unless the target refused
        // explicitly: the target may have granted, so the outcome is "result
        // not received" and Check status can recover it.
        let unknown = |reason| PairingState::ResultNotReceived { reason };
        let Some(result) = result else {
            return if matched.is_some() {
                unknown(None)
            } else {
                PairingState::Cancelled
            };
        };
        match result {
            // `ceremony` returns a grant only after recording the match.
            Ok((receipt, machine_id)) => {
                match self.commit(receipt, machine_id, Some(&active.cancel)).await {
                    Ok(()) => PairingState::Granted,
                    // The cancel was seen before the pin was written, which
                    // leaves the receipt.
                    Err(PairingFailure::NotAdmitted)
                        if active.cancel.is_cancelled() || self.work.is_stopped() =>
                    {
                        unknown(None)
                    }
                    // A failed write leaves the receipt too.
                    Err(PairingFailure::Store) => unknown(Some(PairingFailure::Store)),
                    Err(reason) => refused(reason),
                }
            }
            Err(closed) => {
                if closed.discard_receipt {
                    if let Some(receipt) = matched {
                        if let Err(reason) =
                            self.replace(PairingRecord::Matched(receipt), None).await
                        {
                            return refused(reason);
                        }
                    }
                    refused(closed.reason)
                } else if matched.is_some() {
                    unknown(Some(closed.reason))
                } else {
                    refused(closed.reason)
                }
            }
        }
    }

    /// Check cancellation when the durable operation begins. Once the backend
    /// starts committing, cancellation cannot report that the pin did not land.
    pub(super) async fn commit(
        &self,
        receipt: PairingReceipt,
        machine_id: Option<MachineId>,
        cancel: Option<&CancellationToken>,
    ) -> Result<(), PairingFailure> {
        let cancel = cancel.cloned();
        let committed = self
            .call(move |store| {
                if cancel.is_some_and(|token| token.is_cancelled()) || !receipt.is_unexpired() {
                    return Ok(false);
                }
                store.commit_pairing_grant_with_machine_id(&receipt, machine_id.as_ref())
            })
            .await
            .map_err(|error| match error {
                CoordinatorError::Stopped => PairingFailure::NotAdmitted,
                _ => PairingFailure::Store,
            })?;
        committed.then_some(()).ok_or(PairingFailure::NotAdmitted)
    }

    async fn exchange(
        self: &Arc<Self>,
        active: &Arc<Active>,
        target: &PairingTarget,
        incoming: mpsc::Receiver<LegResult>,
        settlement: &mut Option<ProofSettlement>,
        batch: Option<&BatchChild>,
    ) -> Result<Completed, Closed> {
        let leg = self.choose(active, target, incoming).await?;
        let super::connect::Leg {
            mut wire,
            binding,
            commit,
        } = leg;
        let peer = wire.noise.peer_static();
        let mode = wire.mode();
        if peer != active.start.target || mode.device_initiates() != wire.noise.is_initiator() {
            return Err(PairingFailure::Protocol.into());
        }
        if batch.is_some_and(|batch| binding.confirmer_key != *batch.confirmer().as_bytes()) {
            return Err(PairingFailure::NotAdmitted.into());
        }
        let deadline = active.deadline;
        let claim = PairingClaim {
            start: active.start,
            binding,
            handshake_hash: wire.noise.handshake_hash(),
        };
        let pending = PairingRecord::Pending(active.start);
        let consumed = PairingRecord::Consumed(claim.clone());
        if claim.binding.class != active.start.class {
            self.replace(pending, Some(consumed)).await?;
            let _ = wire
                .send(Frame::Bye(ByeCode::ClassNotAllowed), deadline)
                .await;
            return Err(PairingFailure::ClassNotAllowed.into());
        }

        let claimed = PairingRecord::Claimed(claim.clone());
        // For a responder, only a valid authenticated commit makes the leg
        // eligible here. The initiator claims before writing its commitment.
        self.replace(pending, Some(claimed.clone())).await?;
        let device = self.identity.public_key();
        let exchange = Exchange {
            binding: &claim.binding,
            device_key: device.as_bytes(),
            target_key: peer.as_bytes(),
            mode,
            handshake_hash: &claim.handshake_hash,
        };
        let mut own_nonce = [0; 32];
        OsRng
            .try_fill_bytes(&mut own_nonce)
            .map_err(|_| PairingFailure::Entropy)?;
        let transcript = if mode.device_initiates() {
            let commit = exchange.commitment(&own_nonce);
            wire.send(Frame::Commit(commit), deadline).await?;
            let Frame::Nonce(nonce_r) = next_exchange(&mut wire).await? else {
                return Err(PairingFailure::Protocol.into());
            };
            if nonce_r == own_nonce {
                return Err(PairingFailure::Protocol.into());
            }
            self.replace(claimed, Some(consumed.clone())).await?;
            wire.send(Frame::Reveal(own_nonce), deadline).await?;
            exchange.transcript_hash(&commit, &nonce_r, &own_nonce)
        } else {
            let commit = commit.ok_or(PairingFailure::Protocol)?;
            self.replace(claimed, Some(consumed.clone())).await?;
            wire.send(Frame::Nonce(own_nonce), deadline).await?;
            let Frame::Reveal(nonce_i) = next_exchange(&mut wire).await? else {
                return Err(PairingFailure::Protocol.into());
            };
            if !exchange.verify_reveal(&commit, &own_nonce, &nonce_i) {
                return Err(PairingFailure::Protocol.into());
            }
            exchange.transcript_hash(&commit, &own_nonce, &nonce_i)
        };

        if let (Class::Phone, Some(hook)) = (active.start.class, &self.proof) {
            active.states.send_replace(PairingState::MakingProof);
            let made = tokio::select! {
                biased;
                frame = wire.receive() => return Err(unexpected(frame)),
                made = make_pairing_proof(
                    hook,
                    peer,
                    ProofChallenge::remote_pairing(&claim.handshake_hash),
                    deadline,
                ) => made,
            };
            if let Some((frame, duty)) = made {
                settlement.insert(duty).sending();
                wire.send_encoded(&frame, deadline).await?;
            }
        }
        Ok(Completed {
            wire,
            claim,
            transcript,
        })
    }

    async fn ceremony(
        self: &Arc<Self>,
        active: &Arc<Active>,
        target: &PairingTarget,
        incoming: mpsc::Receiver<LegResult>,
        matched: &mut Option<PairingReceipt>,
        settlement: &mut Option<ProofSettlement>,
        batch: Option<&BatchChild>,
    ) -> Result<(PairingReceipt, Option<MachineId>), Closed> {
        let Completed {
            mut wire,
            claim,
            transcript,
        } = tokio::select! {
            biased;
            reason = async {
                match batch {
                    Some(batch) => batch.stop_before_report().await,
                    None => std::future::pending().await,
                }
            } => return Err(reason.into()),
            result = self.exchange(active, target, incoming, settlement, batch) => result?,
        };
        let deadline = active.deadline;
        let peer = wire.noise.peer_static();
        let attempt = remote_pair::Attempt {
            window: claim.binding.window,
            transcript_hash: transcript,
        };
        if let Some(batch) = batch {
            tokio::select! {
                biased;
                frame = wire.receive() => return Err(unexpected(frame)),
                verdict = batch.approve(attempt) => verdict?,
            }
        } else {
            let details = PairingDetails {
                target_name: target.name.clone(),
                target_fingerprint: peer.fingerprint(),
                confirmer_name: claim.binding.confirmer_name.as_str().to_owned(),
                class: claim.binding.class,
                code: remote_pair::code(&transcript),
            };
            active
                .states
                .send_replace(PairingState::AwaitingConfirmation(details.clone()));
            let decision = tokio::select! {
                biased;
                frame = wire.receive() => return Err(unexpected(frame)),
                decision = self.hooks.confirm(details) => decision,
            };
            if decision != Decision::Confirm {
                wire.send(Frame::Match(false), deadline).await?;
                return Err(PairingFailure::Declined.into());
            }
        }

        let receipt = PairingReceipt {
            start: active.start,
            attempt,
            matched_at: SystemTime::now(),
        };
        // An affirmative match may result in a grant even if the connection
        // fails. Save the matching receipt before that write can reach the target.
        self.replace(
            PairingRecord::Consumed(claim),
            Some(PairingRecord::Matched(receipt)),
        )
        .await?;
        *matched = Some(receipt);
        // These failures occur before the match write was attempted. The target
        // cannot have granted this match, so there is nothing to recover.
        tokio::select! {
            biased;
            frame = wire.receive() => return Err(unexpected(frame).before_match_write()),
            () = ready(()) => {},
        }
        if wire.has_buffered_frame_bytes() {
            return Err(Closed::from(PairingFailure::Protocol).before_match_write());
        }
        wire.send(Frame::Match(true), deadline).await?;
        active.states.send_replace(PairingState::AwaitingGrant);
        if let Some(batch) = batch {
            batch.awaiting_grant();
        }
        let response = wire.receive().await;
        match response {
            Ok(Some(Frame::Result(Outcome::Granted {
                target_key,
                machine_id,
            }))) => {
                if target_key != *peer.as_bytes() {
                    Err(PairingFailure::WrongTarget.into())
                } else if wire.has_buffered_frame_bytes() {
                    Err(PairingFailure::Protocol.into())
                } else {
                    Ok((receipt, machine_id))
                }
            }
            other => Err(unexpected(other)),
        }
    }
}

fn refused(reason: PairingFailure) -> PairingState {
    PairingState::NotGranted {
        reason,
        retry_after: None,
    }
}

async fn next_exchange(wire: &mut Wire) -> Result<Frame, Closed> {
    match wire.receive().await {
        Ok(Some(frame @ (Frame::Commit(_) | Frame::Nonce(_) | Frame::Reveal(_)))) => Ok(frame),
        other => Err(unexpected(other)),
    }
}

fn unexpected(frame: Result<Option<Frame>, PairingFailure>) -> Closed {
    match frame {
        Ok(Some(Frame::Bye(code))) => Closed {
            reason: match code {
                ByeCode::Declined => PairingFailure::Declined,
                ByeCode::Expired => PairingFailure::Expired,
                _ => PairingFailure::PeerRefused,
            },
            discard_receipt: true,
        },
        Ok(Some(Frame::Result(Outcome::NotGranted))) => Closed {
            reason: PairingFailure::PeerRefused,
            discard_receipt: true,
        },
        Ok(Some(_)) => PairingFailure::Protocol.into(),
        Ok(None) => PairingFailure::Transport.into(),
        Err(error) => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::{PairingProof, ProofError, SessionProof};
    use std::sync::Mutex;

    #[derive(Default)]
    struct HashObserver(Mutex<Vec<Hash>>);

    #[async_trait]
    impl AppProof for HashObserver {
        async fn pairing_proof(
            &self,
            _: PublicKey,
            challenge: ProofChallenge,
        ) -> Result<Option<PairingProof>, ProofError> {
            self.0.lock().unwrap().push(challenge.client_data_hash());
            Ok(None)
        }

        async fn pairing_proof_settled(
            &self,
            _: PublicKey,
            _: ProofChallenge,
            _: PairingProofOutcome,
        ) {
            unreachable!("no proof was made")
        }

        async fn session_proof(
            &self,
            _: PublicKey,
            _: ProofChallenge,
        ) -> Result<Option<SessionProof>, ProofError> {
            unreachable!("a pairing has no session")
        }
    }

    #[tokio::test]
    async fn d_role_phone_hook_receives_each_published_client_data_hash() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../test-vectors/remote-pairing-v1/cases.json"
        ))
        .unwrap();
        for vector in vectors["derivations"].as_array().unwrap() {
            let decode = |key: &str| -> Hash {
                hex::decode(vector[key].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            };
            let observer = Arc::new(HashObserver::default());
            let hook: Arc<dyn AppProof> = observer.clone();
            assert!(make_pairing_proof(
                &hook,
                PublicKey::try_from_bytes([9; 32]).unwrap(),
                ProofChallenge::remote_pairing(&decode("handshake_hash")),
                Instant::now() + Duration::from_secs(30),
            )
            .await
            .is_none());
            assert_eq!(
                *observer.0.lock().unwrap(),
                [decode("attestation_client_data_hash")]
            );
        }
    }
}
