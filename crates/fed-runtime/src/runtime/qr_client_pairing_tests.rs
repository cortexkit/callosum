// The client library's `pair_by_qr` against this computer's real listener,
// store and operator commands.
use super::*;
use async_trait::async_trait;
use cortexkit_fed_client::{
    control::{RegistryStore, RegistryUpdate},
    proof::{
        AppProof, PairingProof, PairingProofOutcome, ProofChallenge, ProofError, SessionProof,
    },
    qr_pairing::{pair_by_qr, PairedComputer, QrPairing, QrPairingProgress, QrPairingResult},
    ClientStore, PeerEpoch, SendLogRow, SettlementTransition, StoreError, StoreIdentity,
    UnrecordedSettlement,
};
use fed_core::{
    frame::{CallFrameKind, EffectRef},
    pairing::QrPayload,
    rdv::{RegistryRow, FED_SERVE_CAPABILITY},
    remote_pair::Decision,
};
use std::sync::Mutex;

/// A phone's store with the account's device list and the paired computers. A
/// pairing needs nothing else.
pub(crate) struct PhoneStore {
    pins: Mutex<Vec<PublicKey>>,
    devices: Vec<PublicKey>,
}

impl PhoneStore {
    /// `devices` is the account's device list. No computer is paired.
    pub(crate) fn new(devices: Vec<PublicKey>) -> Self {
        Self {
            pins: Mutex::default(),
            devices,
        }
    }
}

type Stored<T> = Result<T, StoreError>;

impl RegistryStore for PhoneStore {
    fn apply_registry(&self, _: &str, _: PublicKey, _: RegistryUpdate) -> Stored<()> {
        Err(StoreError::Unsupported)
    }
    fn registry_row(&self, account: &str, peer: PublicKey) -> Stored<Option<RegistryRow>> {
        assert_eq!(account, "account-a");
        Ok(self.devices.contains(&peer).then(|| RegistryRow {
            x25519_pubkey_hex: peer.to_hex(),
            ed25519_pubkey_hex: "00".repeat(32),
            name: "Example Computer".into(),
            platform: "linux".into(),
            capabilities: vec![FED_SERVE_CAPABILITY.into()],
            candidates: vec![],
            last_seen_ms: DecimalString::from(1),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: "enrolled".into(),
            supersession_generation: None,
        }))
    }
}

impl ClientStore for PhoneStore {
    fn pin_peer(&self, peer: PublicKey) -> Stored<()> {
        self.pins.lock().unwrap().push(peer);
        Ok(())
    }
    fn is_pinned(&self, peer: PublicKey) -> Stored<bool> {
        Ok(self.pins.lock().unwrap().contains(&peer))
    }
    fn is_tombstoned(&self, _: PublicKey) -> Stored<bool> {
        Ok(false)
    }
    fn local_identity(&self) -> Stored<StoreIdentity> {
        Err(StoreError::Unsupported)
    }
    fn next_sequence(&self) -> Stored<u64> {
        Err(StoreError::Unsupported)
    }
    fn next_catalog_generation(&self) -> Stored<u64> {
        Err(StoreError::Unsupported)
    }
    fn record_intent(&self, _: &PeerEpoch, _: &EffectRef, _: &str, _: &str) -> Stored<()> {
        Err(StoreError::Unsupported)
    }
    fn effect(&self, _: &EffectRef) -> Stored<Option<SendLogRow>> {
        Err(StoreError::Unsupported)
    }
    fn unsettled(&self, _: &str) -> Stored<Vec<SendLogRow>> {
        Err(StoreError::Unsupported)
    }
    fn has_unsettled(&self, _: &str) -> Stored<bool> {
        Err(StoreError::Unsupported)
    }
    fn recorded_sentinel(&self, _: &str, _: &str) -> Stored<Option<EffectRef>> {
        Err(StoreError::Unsupported)
    }
    fn settle_recorded(
        &self,
        _: &EffectRef,
        _: CallFrameKind,
        _: &[u8],
        _: bool,
    ) -> Stored<SettlementTransition> {
        Err(StoreError::Unsupported)
    }
    fn settle_without_outcome(
        &self,
        _: &EffectRef,
        _: UnrecordedSettlement,
    ) -> Stored<SettlementTransition> {
        Err(StoreError::Unsupported)
    }
    fn poison_epoch(&self, _: &str, _: &str, _: &str) -> Stored<()> {
        Err(StoreError::Unsupported)
    }
    fn is_epoch_poisoned(&self, _: &str, _: &str) -> Stored<bool> {
        Err(StoreError::Unsupported)
    }
    fn settled_watermark(&self, _: &str) -> Stored<Option<EffectRef>> {
        Err(StoreError::Unsupported)
    }
}

/// An Android phone, with a genuine chain or one that proves nothing.
#[derive(Default)]
struct AndroidProof {
    genuine: bool,
    settled: Mutex<Vec<PairingProofOutcome>>,
}

#[async_trait]
impl AppProof for AndroidProof {
    async fn pairing_proof(
        &self,
        _: PublicKey,
        challenge: ProofChallenge,
    ) -> Result<Option<PairingProof>, ProofError> {
        let chain = if self.genuine {
            crate::android_proof::fixture::chain(challenge)
        } else {
            vec![vec![0x30; 1200], vec![0x31; 1500], vec![0x32; 1800]]
        };
        Ok(Some(PairingProof::AndroidKey { chain }))
    }
    async fn pairing_proof_settled(&self, _: PublicKey, _: ProofChallenge, outcome: PairingProofOutcome) {
        self.settled.lock().unwrap().push(outcome);
    }
    async fn session_proof(
        &self,
        _: PublicKey,
        _: ProofChallenge,
    ) -> Result<Option<SessionProof>, ProofError> {
        Ok(None)
    }
}

/// Scan this fixture's code with `secret` and hand the words to `operator`,
/// which does what the person at the computer does. `answer` is what the person
/// says when the phone asks whether the computer accepted; without one, the
/// phone must not ask. Returns the result and the computers paired afterwards.
async fn scan(
    fixture: &Fixture,
    phone: &Arc<DeviceKeypair>,
    secret: [u8; 32],
    paired: &[PublicKey],
    proof: Option<Arc<dyn AppProof>>,
    answer: Option<Decision>,
    operator: impl Fn(&str) + Send + Sync,
) -> (QrPairingResult, Vec<PublicKey>, SocketAddr) {
    let (addr, shutdown, task, _) = fixture.listener(TrialLimits::default()).await;
    let store = Arc::new(PhoneStore {
        pins: Mutex::new(paired.to_vec()),
        devices: vec![phone.public(), fixture.local.public()],
    });
    let request = QrPairing {
        scan: QrPayload {
            computer_key: fixture.local.public(),
            secret,
            expiry_unix: u32::MAX,
            name: "another name".into(),
            hints: vec![],
        }
        .encode()
        .unwrap(),
        identity: phone.clone(),
        store: store.clone(),
        account_binding: "account-a".into(),
        addresses: vec![addr.to_string()],
        relay: None,
        proof,
    };
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        pair_by_qr(
            request,
            |step| {
                if let QrPairingProgress::Words(words) = step {
                    operator(&words.join(" "));
                }
            },
            |_| async move { answer.expect("nothing to ask") },
        ),
    )
    .await
    .expect("the pairing ends");
    shutdown.cancel();
    task.await.unwrap();
    let pins = store.pins.lock().unwrap().clone();
    (result, pins, addr)
}

fn account_phone(fixture: &Fixture) -> Arc<DeviceKeypair> {
    let phone = Arc::new(DeviceKeypair::generate().unwrap());
    fixture.seed(&[phone.public()]);
    phone
}

#[tokio::test]
async fn client_pairs_with_the_words_it_shows_and_saves_the_computer() {
    let fixture = Fixture::new();
    let phone = account_phone(&fixture);
    let id = fixture.open();
    let (result, pins, addr) = scan(
        &fixture,
        &phone,
        fixture.secret,
        &[],
        None,
        Some(Decision::Confirm),
        |words| {
            assert_eq!(
                qr_cli_confirm(&fixture.path, id, words, now_ms()).unwrap(),
                RdvPairingConfirmationOutcome::Granted
            );
        },
    )
    .await;
    assert_eq!(
        result,
        QrPairingResult::Paired(PairedComputer {
            key: fixture.local.public(),
            name: "Example Computer".into(),
            address: addr.to_string(),
        })
    );
    assert_eq!(pins, [fixture.local.public()]);
    let row = fixture.store.roster_entry(phone.public()).unwrap().unwrap();
    assert!(row.effective_verified());
}

#[tokio::test]
async fn client_saves_nothing_when_the_computer_does_not_grant() {
    for case in [
        "declined",
        "other words",
        "expired",
        "wrong code",
        "used code",
        "foreign phone",
    ] {
        let fixture = Fixture::new();
        let phone = if case == "foreign phone" {
            Arc::new(DeviceKeypair::generate().unwrap())
        } else {
            account_phone(&fixture)
        };
        let id = fixture.open();
        if case == "used code" {
            assert!(fixture
                .store
                .qr_claim(id, phone.public(), "earlier attempt", now_ms())
                .unwrap());
        }
        let secret = if case == "wrong code" {
            [0x77; 32]
        } else {
            fixture.secret
        };
        let shown = AtomicBool::new(false);
        let (result, pins, _) = scan(&fixture, &phone, secret, &[], None, None, |_| {
            shown.store(true, Ordering::SeqCst);
            match case {
                "declined" => qr_cli_decline(&fixture.path, id, now_ms()).unwrap(),
                "other words" => {
                    qr_cli_confirm(&fixture.path, id, "four other plain words", now_ms()).unwrap();
                }
                _ => {
                    fixture.store.qr_expire_session(id, now_ms()).unwrap();
                }
            }
        })
        .await;
        let (expected, answered) = match case {
            "declined" | "other words" => (QrPairingResult::Declined, true),
            "expired" => (QrPairingResult::Expired, true),
            _ => (QrPairingResult::NoAnswer, false),
        };
        assert_eq!(result, expected, "{case}");
        assert_eq!(shown.load(Ordering::SeqCst), answered, "{case}");
        assert!(pins.is_empty(), "{case}");
        assert!(
            !fixture
                .store
                .roster_entry(phone.public())
                .unwrap()
                .is_some_and(|row| row.effective_verified()),
            "{case}"
        );
    }
}

/// The phone's frame reaches the roster through the listener. A chain that
/// proves nothing costs the mark, not the pairing. Two threads, because the
/// operator's side of `scan` blocks until the proof is judged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_with_an_android_proof_pairs_and_only_a_genuine_one_earns_the_mark() {
    use crate::{android_attest::Refusal, android_proof::ProofState};
    for (genuine, state) in [
        (true, ProofState::Accepted),
        (false, ProofState::Refused(Refusal::Invalid)),
    ] {
        let fixture = Fixture::new();
        crate::android_proof::fixture::trust_test_chains(&fixture.store);
        fixture
            .store
            .android_put_list_for_test(now_ms(), &[crate::android_proof::fixture::OTHER_SERIAL]);
        let phone = account_phone(&fixture);
        let id = fixture.open();
        let proof = Arc::new(AndroidProof {
            genuine,
            ..AndroidProof::default()
        });
        let (result, pins, _) = scan(
            &fixture,
            &phone,
            fixture.secret,
            &[],
            Some(proof.clone()),
            Some(Decision::Confirm),
            |words| {
                // The operator's command waits for a check in progress; this
                // confirmation goes to the store directly.
                let until = std::time::Instant::now() + Duration::from_secs(30);
                while fixture.row(id).android_proof.is_none() {
                    assert!(std::time::Instant::now() < until, "the proof is judged");
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert_eq!(
                    qr_cli_confirm(&fixture.path, id, words, now_ms()).unwrap(),
                    RdvPairingConfirmationOutcome::Granted
                );
            },
        )
        .await;
        assert!(matches!(result, QrPairingResult::Paired(_)), "{result:?}");
        assert_eq!(pins, [fixture.local.public()]);
        assert_eq!(
            *proof.settled.lock().unwrap(),
            [PairingProofOutcome::Accepted]
        );
        let stored = fixture
            .store
            .android_proof(phone.public())
            .unwrap()
            .unwrap();
        assert_eq!(stored.state, state);
        let recorded = fixture
            .store
            .roster_attestation(phone.public())
            .unwrap()
            .unwrap();
        assert_eq!(recorded.public_key.is_some(), genuine);
        assert_eq!(recorded.build_class.is_some(), genuine);
        assert_eq!(recorded.counter, None);
    }
}

#[tokio::test]
async fn client_saves_nothing_when_the_person_denies_the_grant() {
    let fixture = Fixture::new();
    let phone = account_phone(&fixture);
    let id = fixture.open();
    let proof = Arc::new(AndroidProof::default());
    let (result, pins, _) = scan(
        &fixture,
        &phone,
        fixture.secret,
        &[],
        Some(proof.clone()),
        Some(Decision::Decline),
        |words| {
            assert_eq!(
                qr_cli_confirm(&fixture.path, id, words, now_ms()).unwrap(),
                RdvPairingConfirmationOutcome::Granted
            );
        },
    )
    .await;
    assert_eq!(result, QrPairingResult::NotConfirmed);
    assert!(pins.is_empty());
    assert_eq!(
        *proof.settled.lock().unwrap(),
        [PairingProofOutcome::NotUsed]
    );
}

/// A window that this computer opens only to record the proof of a phone it has
/// already paired.
#[tokio::test]
async fn client_proves_itself_to_a_paired_computer_without_a_question() {
    let fixture = Fixture::new();
    let phone = account_phone(&fixture);
    rdv_cli_begin_pairing_ceremony_for_machine(
        &fixture.path,
        phone.public(),
        now_ms() + 60_000,
        None,
    )
    .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&fixture.path, phone.public(), None, "phone")
            .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let id = qr_cli_open_attest(
        &fixture.path,
        &derive_psk(fixture.local.public(), &fixture.secret),
        &phone.public().fingerprint(),
        &[],
        &fixture.credential,
        now_ms(),
    )
    .unwrap();
    let computer = fixture.local.public();
    let (result, pins, addr) = scan(
        &fixture,
        &phone,
        fixture.secret,
        &[computer],
        None,
        None,
        |words| {
            // Stands in for the check of a real App Attest proof, which a test
            // can't make for this handshake.
            assert!(fixture
                .store
                .qr_record_attestation(
                    id,
                    Some(&crate::qr_pairing::attestation_tests::production_key()),
                    now_ms(),
                )
                .unwrap());
            qr_cli_confirm_attest(&fixture.path, id, words, now_ms()).unwrap();
        },
    )
    .await;
    assert_eq!(
        result,
        QrPairingResult::Proved(PairedComputer {
            key: computer,
            name: "Example Computer".into(),
            address: addr.to_string(),
        })
    );
    assert_eq!(pins, [computer], "saved once, before this pairing");
}
