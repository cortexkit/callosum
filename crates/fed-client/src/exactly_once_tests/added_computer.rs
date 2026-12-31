use std::{
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use async_trait::async_trait;
use cortexkit_add_computer::{
    AboutNewComputer, Account, Approval, Approver, ApproverClass, ApprovingDevice, AwaitDecision,
    AwaitPerson, Decided, Entered, NewComputer, PairedComputer, Platform, Proof, Receipt,
    StoredApproval,
};
use fed_core::identity::{DeviceKeypair, PublicKey};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{mpsc, Notify},
    time::{sleep, timeout, Instant},
};

use crate::{
    added_computer::{prepare_proof, save, save_kept, AddedComputer, PreparedProof, SaveError},
    proof::{
        AppProof, PairingProof, PairingProofOutcome, ProofChallenge, ProofError, SessionProof,
    },
    ClientStore,
};

use super::{MemoryStore, GUARD};

const NAME: &str = "New computer";
const MACHINE: [u8; 16] = [42; 16];
const REQUEST: &str = "01J00000000000000000000001";

fn key() -> PublicKey {
    DeviceKeypair::generate().unwrap().public()
}

fn exchange(device_key: String) -> (AwaitPerson, AwaitDecision) {
    let (new, m0) = NewComputer::start(REQUEST).unwrap();
    let code = new.code("4711").unwrap();
    let entered = Entered::scanned(code.scan.as_str()).unwrap();
    let (phone, m1) = Approver::begin(entered, REQUEST, &m0).unwrap();
    let (new, m2) = new
        .answer(
            &m1,
            &AboutNewComputer {
                device_key,
                ed25519: "22".repeat(32),
                machine_key: "33".repeat(32),
                machine_id: hex::encode(MACHINE),
                name: NAME.into(),
                platform: Platform::Macos,
                member: None,
            },
        )
        .unwrap();
    (phone.read(&m2).unwrap().0, new)
}

fn approval(local_key: PublicKey, proof: Option<&PreparedProof>) -> Approval {
    Approval {
        approval_id: Approval::random_id(),
        account: Account {
            id: "01J00000000000000000000002".into(),
            key_id: "key-1".into(),
            public_key: "44".repeat(32),
        },
        approver: ApprovingDevice {
            device_key: local_key.to_hex(),
            ed25519: "55".repeat(32),
            class: ApproverClass::Phone,
            name: "Phone".into(),
            machine_id: None,
        },
        computers: Vec::new(),
        replaces: None,
        effective_after_ms: 0,
        proof: proof.map(|prepared| prepared.proof().clone()),
    }
}

fn stored(phone: AwaitPerson, new: AwaitDecision, approval: &Approval) -> StoredApproval {
    let challenge = phone.proof_challenge();
    let (phone, m3) = phone.approve(approval).unwrap();
    let Decided::Add(received, new) = new.read(&m3).unwrap() else {
        panic!("expected approval");
    };
    assert_eq!(received.proof, approval.proof);
    assert_eq!(new.proof_challenge(), challenge);
    let Receipt::Stored(stored) = phone.read(&new.stored()).unwrap() else {
        panic!("expected stored receipt");
    };
    stored
}

fn android() -> PairingProof {
    PairingProof::AndroidKey {
        chain: vec![vec![251, 255], vec![1]],
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HookEvent {
    Asked(PublicKey, [u8; 32], [u8; 32]),
    Settled(PublicKey, PairingProofOutcome, bool),
}

struct Hook {
    reply: Result<Option<PairingProof>, &'static str>,
    delay: Duration,
    release: Option<Arc<Notify>>,
    store: Arc<MemoryStore>,
    events: mpsc::UnboundedSender<HookEvent>,
}

#[async_trait]
impl AppProof for Hook {
    async fn pairing_proof(
        &self,
        computer: PublicKey,
        challenge: ProofChallenge,
    ) -> Result<Option<PairingProof>, ProofError> {
        self.events
            .send(HookEvent::Asked(
                computer,
                *challenge.as_bytes(),
                challenge.client_data_hash(),
            ))
            .unwrap();
        sleep(self.delay).await;
        self.reply.clone().map_err(Into::into)
    }

    async fn pairing_proof_settled(
        &self,
        computer: PublicKey,
        _: ProofChallenge,
        outcome: PairingProofOutcome,
    ) {
        self.events
            .send(HookEvent::Settled(
                computer,
                outcome,
                self.store.is_pinned(computer).unwrap(),
            ))
            .unwrap();
        if let Some(release) = &self.release {
            release.notified().await;
        }
    }

    async fn session_proof(
        &self,
        _: PublicKey,
        _: ProofChallenge,
    ) -> Result<Option<SessionProof>, ProofError> {
        unreachable!("adding a computer does not open a session")
    }
}

fn hook(
    store: &Arc<MemoryStore>,
    reply: Result<Option<PairingProof>, &'static str>,
    delay: Duration,
    release: Option<Arc<Notify>>,
) -> (Arc<dyn AppProof>, mpsc::UnboundedReceiver<HookEvent>) {
    let (events, read) = mpsc::unbounded_channel();
    (
        Arc::new(Hook {
            reply,
            delay,
            release,
            store: Arc::clone(store),
            events,
        }),
        read,
    )
}

async fn next(events: &mut mpsc::UnboundedReceiver<HookEvent>) -> HookEvent {
    timeout(GUARD, events.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn both_proofs_go_in_message_three_and_settle_before_the_first_pin() {
    let cases = [
        (
            PairingProof::AppAttest {
                key_id: [0; 32],
                attestation: vec![251, 255],
            },
            Proof::AppAttest {
                key_id: "A".repeat(43),
                attestation: "-_8".into(),
            },
        ),
        (
            android(),
            Proof::AndroidKeyAttestation {
                chain: vec!["-_8".into(), "AQ".into()],
            },
        ),
    ];
    let local = key();
    let computer = key();
    for (proof, expected) in cases {
        let store = MemoryStore::new();
        let (phone, new) = exchange(computer.to_hex());
        let challenge = phone.proof_challenge();
        let (hook, mut events) = hook(&store, Ok(Some(proof)), Duration::ZERO, None);
        let mut prepared = prepare_proof(computer, challenge, hook).await.unwrap();
        assert_eq!(*prepared.proof(), expected);
        assert_eq!(
            next(&mut events).await,
            HookEvent::Asked(computer, challenge, Sha256::digest(challenge).into())
        );

        let approved = stored(phone, new, &approval(local, Some(&prepared)));
        prepared.awaiting_account();
        let saved = save(&approved, local, store.clone(), Some(prepared))
            .await
            .unwrap();
        assert_eq!(
            next(&mut events).await,
            HookEvent::Settled(computer, PairingProofOutcome::Accepted, false)
        );
        assert_eq!(
            saved,
            AddedComputer {
                key: computer,
                name: NAME.into(),
                machine_id: MACHINE
            }
        );
        assert!(store.is_pinned(computer).unwrap());
        assert!(timeout(GUARD, events.recv()).await.unwrap().is_none());

        // A repeat should not call pin_peer at all; some stores replace pin metadata on write.
        store.fail_next_pair_commit.store(true, Ordering::SeqCst);
        assert_eq!(
            save(&approved, local, store.clone(), None).await.unwrap(),
            saved
        );
        assert!(store.fail_next_pair_commit.load(Ordering::SeqCst));
    }
}

#[tokio::test(start_paused = true)]
async fn missing_failed_unusable_or_late_proof_does_not_block_approval() {
    let cases = [
        (Ok(None), Duration::ZERO, false),
        (Err("hardware unavailable"), Duration::ZERO, false),
        (
            Ok(Some(PairingProof::AndroidKey {
                chain: vec![vec![]],
            })),
            Duration::ZERO,
            true,
        ),
        (Ok(Some(android())), Duration::from_secs(16), true),
    ];
    let store = MemoryStore::new();
    let local = key();
    let computer = key();
    for (reply, delay, settle) in cases {
        let (phone, new) = exchange(computer.to_hex());
        let challenge = phone.proof_challenge();
        let (hook, mut events) = hook(&store, reply, delay, None);
        let start = Instant::now();
        let proof = prepare_proof(computer, challenge, hook).await;
        assert!(proof.is_none());
        if !delay.is_zero() {
            assert_eq!(start.elapsed(), Duration::from_secs(15));
        }
        assert_eq!(
            next(&mut events).await,
            HookEvent::Asked(computer, challenge, Sha256::digest(challenge).into())
        );
        if settle {
            assert_eq!(
                next(&mut events).await,
                HookEvent::Settled(computer, PairingProofOutcome::NotUsed, false)
            );
        }
        assert!(timeout(GUARD, events.recv()).await.unwrap().is_none());
        assert!(stored(phone, new, &approval(local, None))
            .approval()
            .proof
            .is_none());
    }
}

#[tokio::test]
async fn a_full_approval_can_carry_a_proof_at_the_json_limit() {
    let local = key();
    let computer = key();
    let store = MemoryStore::new();
    for (certificate_bytes, fits) in [(7643, true), (7644, false)] {
        let (phone, new) = exchange(computer.to_hex());
        let challenge = phone.proof_challenge();
        let (hook, mut events) = hook(
            &store,
            Ok(Some(PairingProof::AndroidKey {
                chain: vec![vec![42; certificate_bytes]],
            })),
            Duration::ZERO,
            None,
        );
        let prepared = prepare_proof(computer, challenge, hook).await;
        assert_eq!(prepared.is_some(), fits);
        assert!(matches!(next(&mut events).await, HookEvent::Asked(..)));
        if let Some(prepared) = &prepared {
            assert_eq!(serde_json::to_vec(prepared.proof()).unwrap().len(), 10_240);
        }

        let mut approval = approval(local, prepared.as_ref());
        // Quotes and backslashes each take two JSON bytes. Control characters
        // would take more, but are forbidden in names.
        let name = "\"\\".repeat(32);
        approval.approver.name.clone_from(&name);
        approval.account.key_id = "k".repeat(64);
        approval.replaces = Some(key().to_hex());
        approval.effective_after_ms = 600_000;
        approval.computers = (0..50)
            .map(|id| PairedComputer {
                device_key: key().to_hex(),
                name: name.clone(),
                machine_id: format!("{id:032x}"),
            })
            .collect();
        assert_eq!(stored(phone, new, &approval).approval(), &approval);
        drop(prepared);
        assert_eq!(
            next(&mut events).await,
            HookEvent::Settled(computer, PairingProofOutcome::NotUsed, false)
        );
        assert!(timeout(GUARD, events.recv()).await.unwrap().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_a_proof_distinguishes_no_receipt_from_an_unknown_account_outcome() {
    let local = key();
    let computer = key();
    for (ending, outcome) in [
        ("declined", PairingProofOutcome::NotUsed),
        ("invalid receipt", PairingProofOutcome::NotUsed),
        ("account reply lost", PairingProofOutcome::Unknown),
        ("account rejected", PairingProofOutcome::NotUsed),
    ] {
        let store = MemoryStore::new();
        let (phone, new) = exchange(computer.to_hex());
        let challenge = phone.proof_challenge();
        let (hook, mut events) = hook(&store, Ok(Some(android())), Duration::ZERO, None);
        let mut prepared = prepare_proof(computer, challenge, hook).await.unwrap();
        assert_eq!(
            next(&mut events).await,
            HookEvent::Asked(computer, challenge, Sha256::digest(challenge).into())
        );
        match ending {
            "declined" => assert!(matches!(new.read(&phone.decline()).unwrap(), Decided::No)),
            "invalid receipt" => {
                let (waiting, m3) = phone.approve(&approval(local, Some(&prepared))).unwrap();
                assert!(matches!(new.read(&m3).unwrap(), Decided::Add(..)));
                assert!(waiting.read(b"invalid receipt").is_err());
            }
            _ => {
                let _ = stored(phone, new, &approval(local, Some(&prepared)));
                prepared.awaiting_account();
            }
        }
        if ending == "account rejected" {
            prepared.not_used().await;
        } else {
            // A native app may drop its handle outside the Tokio runtime.
            std::thread::spawn(move || drop(prepared)).join().unwrap();
        }
        assert_eq!(
            next(&mut events).await,
            HookEvent::Settled(computer, outcome, false),
            "{ending}"
        );
        assert!(timeout(GUARD, events.recv()).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn saving_refuses_invalid_own_and_removed_keys() {
    let local = key();
    let computer = key();
    let (phone, new) = exchange(computer.to_hex());
    let good = stored(phone, new, &approval(local, None));

    let store = MemoryStore::new();
    assert!(matches!(
        save(&good, computer, store.clone(), None).await,
        Err(SaveError::OwnKey)
    ));
    assert!(!store.is_pinned(computer).unwrap());

    let (phone, new) = exchange("00".repeat(32));
    let invalid = stored(phone, new, &approval(local, None));
    assert!(matches!(
        save(&invalid, local, store.clone(), None).await,
        Err(SaveError::InvalidKey)
    ));
    assert!(store.state.lock().unwrap().pins.is_empty());

    assert_eq!(
        save(&good, local, store.clone(), None).await.unwrap().key,
        computer
    );
    assert!(store.is_pinned(computer).unwrap());

    let removed = MemoryStore::new();
    removed.state.lock().unwrap().remove_for_good(computer);
    assert!(matches!(
        save(&good, local, removed.clone(), None).await,
        Err(SaveError::Removed)
    ));
    assert!(!removed.is_pinned(computer).unwrap());
}

#[tokio::test]
async fn a_kept_yes_saves_the_same_pairing_after_a_restart() {
    let local = key();
    let computer = key();
    let (phone, new) = exchange(computer.to_hex());
    let receipt = stored(phone, new, &approval(local, None));
    let kept = AddedComputer::from_approval(&receipt).unwrap();
    assert_eq!(
        (kept.key, kept.name.as_str(), kept.machine_id),
        (computer, NAME, MACHINE)
    );

    let store = MemoryStore::new();
    assert!(matches!(
        save_kept(kept.clone(), computer, store.clone()).await,
        Err(SaveError::OwnKey)
    ));
    assert!(store.state.lock().unwrap().pins.is_empty());
    for _ in 0..2 {
        let saved = save_kept(kept.clone(), local, store.clone()).await.unwrap();
        assert_eq!(saved, kept);
        assert!(store.is_pinned(computer).unwrap());
    }
    // The receipt itself still gives the same pairing.
    assert_eq!(
        save(&receipt, local, store.clone(), None).await.unwrap(),
        kept
    );

    store.state.lock().unwrap().remove_for_good(computer);
    assert!(matches!(
        save_kept(kept.clone(), local, store.clone()).await,
        Err(SaveError::Removed)
    ));
    let removed = MemoryStore::new();
    removed.state.lock().unwrap().remove_for_good(computer);
    assert!(matches!(
        save_kept(kept, local, removed.clone()).await,
        Err(SaveError::Removed)
    ));
    assert!(!removed.is_pinned(computer).unwrap());
}

#[tokio::test]
async fn saving_finishes_after_the_caller_stops_waiting_for_settlement() {
    let store = MemoryStore::new();
    let computer = key();
    let local = key();
    let (phone, new) = exchange(computer.to_hex());
    let challenge = phone.proof_challenge();
    let release = Arc::new(Notify::new());
    let (hook, mut events) = hook(
        &store,
        Ok(Some(android())),
        Duration::ZERO,
        Some(release.clone()),
    );
    let mut prepared = prepare_proof(computer, challenge, hook).await.unwrap();
    assert!(matches!(next(&mut events).await, HookEvent::Asked(..)));
    let approved = stored(phone, new, &approval(local, Some(&prepared)));
    prepared.awaiting_account();

    let waiter = tokio::spawn({
        let store = store.clone();
        async move { save(&approved, local, store, Some(prepared)).await }
    });
    assert_eq!(
        next(&mut events).await,
        HookEvent::Settled(computer, PairingProofOutcome::Accepted, false)
    );
    assert!(!store.is_pinned(computer).unwrap());
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    release.notify_one();
    timeout(GUARD, async {
        while !store.is_pinned(computer).unwrap() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}
