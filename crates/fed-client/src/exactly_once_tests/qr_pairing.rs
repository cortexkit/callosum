//! The phone's side of a pairing by QR code against a scripted computer. The
//! tests against Callosum's real computer side are in fed-module.

use super::*;
use async_trait::async_trait;
use cortexkit_fed_client::{
    control::RelayControlHandle,
    proof::{
        AppProof, PairingProof, PairingProofOutcome, ProofChallenge, ProofError, SessionProof,
    },
    qr_pairing::{
        pair_by_qr, Ceremony, PairedComputer, QrPairing, QrPairingFailure, QrPairingProgress,
        QrPairingResult,
    },
};
use fed_core::{
    identity::CloudSigner,
    pairing::{
        confirmation_words, declined_frame, derive_psk, expired_frame, granted_frame,
        pairing_trial, QrPayload,
    },
    rdv::{DecimalString, RegistryRow, FED_SERVE_CAPABILITY},
    remote_pair::Decision,
    transport::{initiate_qr_pairing, read_handshake_record},
};
use std::sync::atomic::Ordering;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    time::Instant,
};

#[path = "qr_pairing_relay.rs"]
mod relay;

const SECRET: [u8; 32] = [0x5a; 32];
const ACCOUNT: &str = "qr-test-account";

fn keypair() -> Arc<DeviceKeypair> {
    Arc::new(DeviceKeypair::generate().unwrap())
}

fn code(computer: PublicKey, secret: [u8; 32]) -> String {
    QrPayload {
        computer_key: computer,
        secret,
        expiry_unix: u32::MAX,
        name: "a name that the code claims".into(),
        hints: vec![],
    }
    .encode()
    .unwrap()
}

/// The computer's side of the handshake. `None` is a refusal without a byte.
async fn answer(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    computer: &Arc<DeviceKeypair>,
) -> Option<NoiseSession> {
    let msg1 = read_handshake_record::<96>(stream).await.ok()?;
    answer_to(&msg1, stream, computer).await
}

/// [`answer`], for a first message that was read before.
async fn answer_to(
    msg1: &[u8; 96],
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    computer: &Arc<DeviceKeypair>,
) -> Option<NoiseSession> {
    let psk = derive_psk(computer.public(), &SECRET);
    let handshake = pairing_trial(msg1, computer.clone(), Some(&psk)).unwrap()?;
    let noise = handshake.finish().unwrap().send_message2(stream).await;
    Some(noise.unwrap())
}

/// A row of the account's signed device list.
fn row(key: PublicKey, platform: &str, serves: bool) -> RegistryRow {
    RegistryRow {
        x25519_pubkey_hex: key.to_hex(),
        ed25519_pubkey_hex: "00".repeat(32),
        name: "Studio\u{200b} Mac".into(),
        platform: platform.into(),
        capabilities: serves
            .then(|| FED_SERVE_CAPABILITY.into())
            .into_iter()
            .collect(),
        candidates: vec![],
        last_seen_ms: DecimalString::from(1u64),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: "enrolled".into(),
        supersession_generation: None,
    }
}

/// What the person answers when asked whether the computer accepted the words.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Person {
    Yes,
    No,
    Silent,
}

struct Phone {
    store: Arc<MemoryStore>,
    key: Arc<DeviceKeypair>,
    seen: Mutex<Vec<QrPairingProgress>>,
    hook: Option<Arc<Hook>>,
    relay: Option<(RelayControlHandle, Arc<dyn CloudSigner>)>,
    person: Person,
    questions: Mutex<Vec<PairedComputer>>,
}

impl Phone {
    fn new() -> Self {
        Self {
            store: MemoryStore::new(),
            key: keypair(),
            seen: Mutex::default(),
            hook: None,
            relay: None,
            person: Person::Yes,
            questions: Mutex::default(),
        }
    }

    /// A phone whose account has this phone and `computer`.
    fn of_account(computer: PublicKey) -> Self {
        Self::with_key(keypair(), computer)
    }

    fn with_key(key: Arc<DeviceKeypair>, computer: PublicKey) -> Self {
        let phone = Self { key, ..Self::new() };
        phone.list(row(phone.key.public(), "android", false));
        phone.list(row(computer, "macos", true));
        phone
    }

    fn list(&self, row: RegistryRow) {
        let key = PublicKey::from_hex(&row.x25519_pubkey_hex).unwrap();
        let mut state = self.store.state.lock().unwrap();
        state.registry.insert((ACCOUNT.into(), key), row);
    }

    async fn ask(&self, computer: PairedComputer) -> Decision {
        assert!(!self.pins().contains(&computer.key), "asked before saving");
        self.questions.lock().unwrap().push(computer);
        match self.person {
            Person::Yes => Decision::Confirm,
            Person::No => Decision::Decline,
            Person::Silent => std::future::pending().await,
        }
    }

    fn request(&self, scan: String, addresses: Vec<String>) -> QrPairing<MemoryStore> {
        QrPairing {
            scan,
            identity: self.key.clone(),
            store: self.store.clone(),
            account_binding: ACCOUNT.into(),
            addresses,
            relay: self.relay.clone(),
            proof: self.hook.clone().map(|hook| hook as Arc<dyn AppProof>),
        }
    }

    async fn scan(&self, scan: String, addresses: Vec<String>) -> QrPairingResult {
        timeout(
            GUARD,
            pair_by_qr(
                self.request(scan, addresses),
                |step| self.seen.lock().unwrap().push(step),
                |computer| self.ask(computer),
            ),
        )
        .await
        .expect("the pairing ends")
    }

    fn pins(&self) -> HashSet<PublicKey> {
        self.store.state.lock().unwrap().pins.clone()
    }

    fn words(&self) -> Option<[&'static str; 4]> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .find_map(|step| match step {
                QrPairingProgress::Words(words) => Some(*words),
                _ => None,
            })
    }
}

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    (listener, address)
}

/// An address on which nothing listens.
async fn closed_address() -> String {
    listen().await.1
}

#[tokio::test]
async fn qr_pairing_saves_only_after_an_exact_grant() {
    let recorded: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/frames.json"
    ))
    .unwrap();
    let mut cases = Vec::new();
    for case in recorded["cases"].as_array().unwrap() {
        if case["session"] == "pairing" {
            let record = case["records"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["direction"] == "computer_to_phone")
                .unwrap();
            cases.push((
                case["id"].as_str().unwrap().to_owned(),
                hex::decode(record["plaintext_frame_hex"].as_str().unwrap()).unwrap(),
                case["expected"]["phone_outcome"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            ));
        }
    }
    for header in [
        r#"{"type":"hello"}"#,
        r#"{"type":"catalog","generation":1}"#,
        r#"{"type":"pairing_attestation","key_id":"AA","attestation":"AA"}"#,
        r#"{"type":"bye","code":"fed_rekey"}"#,
        r#"{"type":"bye","code":"fed_pairing_failed"}"#,
        r#"{"type":"some_future_frame"}"#,
        "not json",
    ] {
        cases.push((
            header.to_owned(),
            encode_frame(header.as_bytes(), &[]).unwrap(),
            "protocol_violation".to_owned(),
        ));
    }
    cases.push((
        "two results at once".to_owned(),
        [granted_frame(), declined_frame()].concat(),
        "protocol_violation".to_owned(),
    ));

    let computer = keypair();
    for (id, frame, outcome) in cases {
        let phone = Phone::of_account(computer.public());
        let (listener, address) = listen().await;
        let serve = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut noise = answer(&mut stream, &computer).await.unwrap();
            noise.send_all(&mut stream, &frame).await.unwrap();
            // The phone never sends anything here, so this ends when it closes.
            assert_eq!(stream.read(&mut [0]).await.unwrap_or(0), 0, "{id}");
            noise.handshake_hash()
        };
        let (result, handshake_hash) = tokio::join!(
            phone.scan(code(computer.public(), SECRET), vec![address.clone()]),
            async { timeout(GUARD, serve).await.unwrap() },
        );
        let expected = match outcome.as_str() {
            "granted" => QrPairingResult::Paired(PairedComputer {
                key: computer.public(),
                name: "Studio Mac".into(),
                address,
            }),
            "declined" => QrPairingResult::Declined,
            "expired" => QrPairingResult::Expired,
            _ => QrPairingResult::Failed(QrPairingFailure::Protocol),
        };
        assert_eq!(result, expected, "{id}");
        assert_eq!(
            phone.pins().contains(&computer.public()),
            outcome == "granted",
            "{id}"
        );
        assert_eq!(
            phone.questions.lock().unwrap().len(),
            usize::from(outcome == "granted"),
            "{id}: only a grant is a question"
        );
        assert_eq!(
            *phone.seen.lock().unwrap(),
            [
                QrPairingProgress::Connecting {
                    computer_name: "Studio Mac".into()
                },
                QrPairingProgress::Words(confirmation_words(&handshake_hash)),
            ],
            "{id}"
        );
    }
}

#[tokio::test]
async fn qr_pairing_that_cannot_be_saved_is_not_reported_as_paired() {
    let computer = keypair();
    let phone = Phone::of_account(computer.public());
    phone
        .store
        .fail_next_pair_commit
        .store(true, Ordering::SeqCst);
    let (listener, address) = listen().await;
    let (result, ()) = tokio::join!(
        phone.scan(code(computer.public(), SECRET), vec![address]),
        async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut noise = answer(&mut stream, &computer).await.unwrap();
            noise.send_all(&mut stream, &granted_frame()).await.unwrap();
        },
    );
    assert_eq!(result, QrPairingResult::Failed(QrPairingFailure::Store));
    assert!(phone.pins().is_empty());
}

#[tokio::test]
async fn qr_pairing_tells_other_codes_from_newer_and_old_ones() {
    let computer = keypair();
    let good = code(computer.public(), SECRET);
    let mut old = QrPayload::parse(&good, 0).unwrap();
    old.expiry_unix = 1;
    let newer_byte = {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let mut bytes = URL_SAFE_NO_PAD
            .decode(good.strip_prefix("ckpair:1/").unwrap())
            .unwrap();
        bytes[0] = 2;
        format!("ckpair:1/{}", URL_SAFE_NO_PAD.encode(bytes))
    };
    for (scan, expected) in [
        (String::new(), QrPairingResult::NotAPairingCode),
        (
            "https://example.com".into(),
            QrPairingResult::NotAPairingCode,
        ),
        ("ckpair:x/AAAA".into(), QrPairingResult::NotAPairingCode),
        (format!("{good}A"), QrPairingResult::NotAPairingCode),
        (
            "ckpair:2/".to_owned() + &"A".repeat(900),
            QrPairingResult::NewerVersion,
        ),
        (newer_byte, QrPairingResult::NewerVersion),
        (old.encode().unwrap(), QrPairingResult::Expired),
    ] {
        let phone = Phone::of_account(computer.public());
        let (listener, address) = listen().await;
        assert_eq!(
            phone.scan(scan.clone(), vec![address]).await,
            expected,
            "{scan:.40}"
        );
        assert!(phone.seen.lock().unwrap().is_empty(), "{scan:.40}");
        assert!(
            timeout(ABSENCE, listener.accept()).await.is_err(),
            "a refused code dials nothing: {scan:.40}"
        );
    }
}

#[tokio::test]
async fn qr_pairing_tries_addresses_in_order_and_tells_no_path_from_no_answer() {
    let computer = keypair();
    let scan = code(computer.public(), SECRET);

    let phone = Phone::of_account(computer.public());
    let closed = closed_address().await;
    assert_eq!(
        phone.scan(scan.clone(), vec![closed.clone()]).await,
        QrPairingResult::NoNetworkPath
    );
    assert_eq!(
        phone.scan(scan.clone(), vec![]).await,
        QrPairingResult::NoNetworkPath
    );

    // Another device answers at the second address and refuses. The computer
    // is at the third, and the fourth isn't needed any more.
    let (stranger, second) = listen().await;
    let (listener, third) = listen().await;
    let (unused, fourth) = listen().await;
    let other = keypair();
    let (result, ()) = tokio::join!(
        phone.scan(
            scan.clone(),
            vec![closed, second, third.clone(), third.clone(), fourth]
        ),
        async {
            let (mut stream, _) = stranger.accept().await.unwrap();
            assert!(answer(&mut stream, &other).await.is_none());
            drop(stream);
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut noise = answer(&mut stream, &computer).await.unwrap();
            noise.send_all(&mut stream, &granted_frame()).await.unwrap();
        },
    );
    assert!(
        matches!(&result, QrPairingResult::Paired(paired) if paired.address == third),
        "{result:?}"
    );
    assert!(timeout(ABSENCE, unused.accept()).await.is_err());

    // The computer answers but closes without a result.
    let phone = Phone::of_account(computer.public());
    let (listener, address) = listen().await;
    let (result, ()) = tokio::join!(phone.scan(scan, vec![address]), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        answer(&mut stream, &computer).await.unwrap();
    });
    assert_eq!(result, QrPairingResult::NoAnswer);
    assert!(phone.words().is_some());
    assert!(phone.pins().is_empty());
}

#[derive(Clone)]
enum Reply {
    After(Duration, PairingProof),
    Nothing,
    Failure,
    Never,
}

struct Hook {
    reply: Reply,
    asked: Mutex<Vec<(PublicKey, ProofChallenge)>>,
    settled: Mutex<Vec<(PublicKey, PairingProofOutcome, usize)>>,
    store: Arc<MemoryStore>,
}

impl Hook {
    fn new(store: &Arc<MemoryStore>, reply: Reply) -> Arc<Self> {
        Arc::new(Self {
            reply,
            asked: Mutex::default(),
            settled: Mutex::default(),
            store: store.clone(),
        })
    }
}

#[async_trait]
impl AppProof for Hook {
    async fn pairing_proof(
        &self,
        computer: PublicKey,
        challenge: ProofChallenge,
    ) -> Result<Option<PairingProof>, ProofError> {
        self.asked.lock().unwrap().push((computer, challenge));
        match &self.reply {
            Reply::After(delay, proof) => {
                tokio::time::sleep(*delay).await;
                Ok(Some(proof.clone()))
            }
            Reply::Nothing => Ok(None),
            Reply::Failure => Err("no secure hardware".into()),
            Reply::Never => std::future::pending().await,
        }
    }

    async fn pairing_proof_settled(
        &self,
        computer: PublicKey,
        challenge: ProofChallenge,
        outcome: PairingProofOutcome,
    ) {
        assert_eq!(self.asked.lock().unwrap()[..], [(computer, challenge)]);
        // Finishing late shows that the pairing waits for the app.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let pins = self.store.state.lock().unwrap().pins.len();
        self.settled.lock().unwrap().push((computer, outcome, pins));
    }

    async fn session_proof(
        &self,
        _: PublicKey,
        _: ProofChallenge,
    ) -> Result<Option<SessionProof>, ProofError> {
        unreachable!("a pairing has no session")
    }
}

fn android() -> PairingProof {
    PairingProof::AndroidKey {
        chain: vec![vec![1, 2, 3], vec![4, 5]],
    }
}

/// Run everything after the handshake in memory, with simulated time.
async fn in_memory<F: std::future::Future<Output = ()>>(
    phone: &Phone,
    already_paired: bool,
    computer: impl FnOnce(DuplexStream, NoiseSession) -> F,
) -> (QrPairingResult, Duration) {
    let key = keypair();
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let (noise, answered) = tokio::join!(
        initiate_qr_pairing(&mut client, phone.key.clone(), key.public(), &SECRET),
        answer(&mut server, &key),
    );
    let started = Instant::now();
    let ceremony = Ceremony {
        computer: PairedComputer {
            key: key.public(),
            name: String::new(),
            address: "memory".into(),
        },
        already_paired,
        store: phone.store.clone(),
        proof: phone.hook.clone().map(|hook| hook as Arc<dyn AppProof>),
    };
    let phone_side = async {
        let result = ceremony
            .run(
                client,
                noise.unwrap(),
                |step| phone.seen.lock().unwrap().push(step),
                |computer| phone.ask(computer),
            )
            .await;
        (result, started.elapsed())
    };
    tokio::join!(phone_side, computer(server, answered.unwrap())).0
}

#[tokio::test(start_paused = true)]
async fn qr_pairing_waits_130_seconds_for_the_result() {
    for (after, granted) in [(129, true), (131, false)] {
        let phone = Phone::new();
        let (result, took) = in_memory(&phone, false, |mut stream, mut noise| async move {
            tokio::time::sleep(Duration::from_secs(after)).await;
            let _ = noise.send_all(&mut stream, &granted_frame()).await;
        })
        .await;
        if granted {
            assert!(matches!(result, QrPairingResult::Paired(_)), "{result:?}");
        } else {
            assert_eq!(result, QrPairingResult::NoAnswer);
            assert_eq!(took.as_secs(), 130);
        }
        assert_eq!(phone.pins().len(), usize::from(granted));
    }
}

/// Read the phone's frames until `expected` arrived completely.
async fn expect_frame(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    noise: &mut NoiseSession,
    expected: &[u8],
) {
    let mut bytes = Vec::new();
    while bytes.len() < expected.len() {
        noise.recv_chunk(stream, &mut bytes).await.unwrap();
    }
    assert_eq!(bytes, expected);
}

#[tokio::test(start_paused = true)]
async fn qr_proof_is_sent_before_the_words_and_settled_before_the_pin() {
    for (frame, outcome) in [
        (granted_frame(), PairingProofOutcome::Accepted),
        (declined_frame(), PairingProofOutcome::Refused),
        (expired_frame(), PairingProofOutcome::Refused),
        (vec![], PairingProofOutcome::Unknown),
    ] {
        let mut phone = Phone::new();
        let hook = Hook::new(
            &phone.store,
            Reply::After(Duration::from_secs(14), android()),
        );
        phone.hook = Some(hook.clone());
        let phone = &phone;
        let hash = Mutex::new([0; 32]);
        let (result, _) = in_memory(phone, false, |mut stream, mut noise| {
            *hash.lock().unwrap() = noise.handshake_hash();
            let seen = &phone.seen;
            async move {
                tokio::time::sleep(Duration::from_secs(13)).await;
                assert_eq!(*seen.lock().unwrap(), [QrPairingProgress::MakingProof]);
                expect_frame(&mut stream, &mut noise, &android().frame().unwrap()).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert_eq!(
                    seen.lock().unwrap()[1..],
                    [QrPairingProgress::Words(confirmation_words(
                        &noise.handshake_hash()
                    ))]
                );
                if !frame.is_empty() {
                    noise.send_all(&mut stream, &frame).await.unwrap();
                }
            }
        })
        .await;
        let asked = hook.asked.lock().unwrap().clone();
        let [(computer, challenge)] = asked[..] else {
            panic!("asked once");
        };
        assert_eq!(
            challenge,
            ProofChallenge::qr_pairing(&*hash.lock().unwrap())
        );
        // The app had finished with its key before the pin was written.
        assert_eq!(*hook.settled.lock().unwrap(), [(computer, outcome, 0)]);
        assert_eq!(
            matches!(result, QrPairingResult::Paired(_)),
            outcome == PairingProofOutcome::Accepted
        );
    }
}

#[tokio::test(start_paused = true)]
async fn qr_pairing_goes_on_without_a_missing_failed_or_late_proof() {
    let too_long = PairingProof::AndroidKey {
        chain: vec![vec![0; 16 * 1024]],
    };
    let late = Duration::from_secs(20);
    for (reply, words_after, not_used) in [
        (Reply::Nothing, 0, false),
        (Reply::Failure, 0, false),
        (Reply::Never, 15, false),
        (Reply::After(late, android()), 15, true),
        (Reply::After(Duration::ZERO, too_long), 0, true),
    ] {
        let mut phone = Phone::new();
        let hook = Hook::new(&phone.store, reply);
        phone.hook = Some(hook.clone());
        let phone = &phone;
        let (result, _) = in_memory(phone, false, |mut stream, mut noise| async move {
            tokio::time::sleep(Duration::from_secs(words_after + 1)).await;
            assert!(phone.words().is_some(), "words after {words_after} s");
            tokio::time::sleep(Duration::from_secs(60)).await;
            // Nothing came before the result, not even part of a proof.
            noise.send_all(&mut stream, &granted_frame()).await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        })
        .await;
        assert!(matches!(result, QrPairingResult::Paired(_)), "{result:?}");
        let outcomes: Vec<_> = hook.settled.lock().unwrap().iter().map(|s| s.1).collect();
        let expected: &[_] = if not_used {
            &[PairingProofOutcome::NotUsed]
        } else {
            &[]
        };
        assert_eq!(outcomes, expected);
    }
}

#[tokio::test(start_paused = true)]
async fn qr_pairing_that_ends_or_is_cancelled_during_the_proof_still_settles_it() {
    // The computer declines while the app is still making its key.
    let mut phone = Phone::new();
    let hook = Hook::new(
        &phone.store,
        Reply::After(Duration::from_secs(5), android()),
    );
    phone.hook = Some(hook.clone());
    let (result, took) = in_memory(&phone, false, |mut stream, mut noise| async move {
        noise
            .send_all(&mut stream, &declined_frame())
            .await
            .unwrap();
        stream.flush().await.unwrap();
    })
    .await;
    assert_eq!(result, QrPairingResult::Declined);
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(phone.words().is_none());
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        hook.settled.lock().unwrap()[0].1,
        PairingProofOutcome::NotUsed
    );

    // The app cancels after its proof was sent.
    let mut phone = Phone::new();
    let hook = Hook::new(&phone.store, Reply::After(Duration::ZERO, android()));
    phone.hook = Some(hook.clone());
    let cancelled = timeout(
        Duration::from_secs(10),
        in_memory(&phone, false, |stream, noise| async move {
            let _open = (stream, noise);
            std::future::pending::<()>().await;
        }),
    )
    .await;
    assert!(cancelled.is_err());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        hook.settled.lock().unwrap()[0].1,
        PairingProofOutcome::Unknown
    );
    assert!(phone.pins().is_empty());
}

/// A type check: apps run the pairing on their own executor threads.
#[allow(dead_code)]
fn pairing_future_is_send(request: QrPairing<MemoryStore>) -> impl Send {
    pair_by_qr(request, |_| {}, |_| async { Decision::Confirm })
}

#[tokio::test]
async fn qr_pairing_dials_only_a_live_computer_of_this_account() {
    let computer = keypair();
    let key = computer.public();
    let scan = code(key, SECRET);
    let without_own_row = Phone::new();
    without_own_row.list(row(key, "macos", true));
    let unknown = Phone::of_account(keypair().public());
    let not_serving = Phone::of_account(key);
    not_serving.list(row(key, "macos", false));
    let not_a_computer = Phone::of_account(key);
    not_a_computer.list(row(key, "ios", true));
    let removed = Phone::of_account(key);
    removed.store.state.lock().unwrap().remove_for_good(key);
    let unreadable = Phone::of_account(key);
    unreadable
        .store
        .state
        .lock()
        .unwrap()
        .tombstone_lookup_failed = true;
    // Being paired once doesn't replace the account's list.
    let paired_elsewhere = Phone::of_account(keypair().public());
    paired_elsewhere.store.pin_peer(key).unwrap();

    for (name, phone, expected) in [
        ("no list yet", Phone::new(), QrPairingResult::NotReady),
        (
            "own row missing",
            without_own_row,
            QrPairingResult::NotReady,
        ),
        ("unknown", unknown, QrPairingResult::NotInAccount),
        ("not serving", not_serving, QrPairingResult::NotInAccount),
        (
            "not a computer",
            not_a_computer,
            QrPairingResult::NotInAccount,
        ),
        ("removed", removed, QrPairingResult::NotInAccount),
        (
            "paired, not listed",
            paired_elsewhere,
            QrPairingResult::NotInAccount,
        ),
        (
            "unreadable",
            unreadable,
            QrPairingResult::Failed(QrPairingFailure::Store),
        ),
    ] {
        let (listener, address) = listen().await;
        assert_eq!(
            phone.scan(scan.clone(), vec![address]).await,
            expected,
            "{name}"
        );
        assert!(phone.seen.lock().unwrap().is_empty(), "{name}");
        assert!(
            timeout(ABSENCE, listener.accept()).await.is_err(),
            "{name} must not be dialed"
        );
    }
}

/// A fake code leads to a computer that grants anything. Only the person can
/// say that their own computer accepted the words.
#[tokio::test(start_paused = true)]
async fn qr_grant_saves_nothing_without_the_persons_yes() {
    for (person, outcome) in [
        (Person::Yes, PairingProofOutcome::Accepted),
        (Person::No, PairingProofOutcome::NotUsed),
        (Person::Silent, PairingProofOutcome::NotUsed),
    ] {
        let mut phone = Phone::new();
        phone.person = person;
        let hook = Hook::new(&phone.store, Reply::After(Duration::ZERO, android()));
        phone.hook = Some(hook.clone());
        // Far longer than any limit of the connection.
        let hours = Duration::from_secs(4 * 3600);
        let ended = timeout(
            hours,
            in_memory(&phone, false, |mut stream, mut noise| async move {
                expect_frame(&mut stream, &mut noise, &android().frame().unwrap()).await;
                noise.send_all(&mut stream, &granted_frame()).await.unwrap();
                // The phone closes before it asks.
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }),
        )
        .await;
        let questions = phone.questions.lock().unwrap().len();
        assert_eq!(questions, 1, "{person:?}");
        match person {
            Person::Yes => assert!(matches!(ended.unwrap().0, QrPairingResult::Paired(_))),
            Person::No => assert_eq!(ended.unwrap().0, QrPairingResult::NotConfirmed),
            // Nobody answered, and the app gave up: the call was dropped.
            Person::Silent => assert!(ended.is_err()),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let settled = hook.settled.lock().unwrap();
        assert_eq!(settled.len(), 1, "{person:?}");
        assert_eq!((settled[0].1, settled[0].2), (outcome, 0), "{person:?}");
        assert_eq!(phone.pins().len(), usize::from(person == Person::Yes));
    }
}

/// Once the person said yes, the app's key and the computer are saved together,
/// even if the app stops waiting in between.
#[tokio::test(start_paused = true)]
async fn qr_pairing_dropped_after_the_yes_still_saves_the_computer() {
    let mut phone = Phone::new();
    let hook = Hook::new(&phone.store, Reply::After(Duration::ZERO, android()));
    phone.hook = Some(hook.clone());
    // The app takes 50 ms to handle its key, and the caller leaves after 20.
    let ended = timeout(
        Duration::from_millis(20),
        in_memory(&phone, false, |mut stream, mut noise| async move {
            expect_frame(&mut stream, &mut noise, &android().frame().unwrap()).await;
            noise.send_all(&mut stream, &granted_frame()).await.unwrap();
        }),
    )
    .await;
    assert!(ended.is_err());
    assert_eq!(phone.questions.lock().unwrap().len(), 1);
    assert!(phone.pins().is_empty());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(phone.pins().len(), 1);
    assert_eq!(
        hook.settled.lock().unwrap()[0].1,
        PairingProofOutcome::Accepted
    );
}

#[tokio::test(start_paused = true)]
async fn qr_grant_of_a_paired_computer_asks_and_saves_nothing() {
    let mut phone = Phone::new();
    let hook = Hook::new(&phone.store, Reply::After(Duration::ZERO, android()));
    phone.hook = Some(hook.clone());
    let (result, _) = in_memory(&phone, true, |mut stream, mut noise| async move {
        expect_frame(&mut stream, &mut noise, &android().frame().unwrap()).await;
        noise.send_all(&mut stream, &granted_frame()).await.unwrap();
    })
    .await;
    assert!(matches!(result, QrPairingResult::Proved(_)), "{result:?}");
    assert!(phone.questions.lock().unwrap().is_empty());
    // This store has no pin, so a second save would show.
    assert!(phone.pins().is_empty());
    assert_eq!(
        hook.settled.lock().unwrap()[0].1,
        PairingProofOutcome::Accepted
    );
}
