//! The app's proof in an ordinary session (fed-wire §3.6.1): the first frame
//! after hello, and never a reason for the session to fail.

use super::*;
use async_trait::async_trait;
use cortexkit_fed_client::proof::{
    AppProof, PairingProof, PairingProofOutcome, ProofChallenge, ProofError, SessionProof,
};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::time::Instant;

#[derive(Clone)]
enum Reply {
    Proof(SessionProof),
    Nothing,
    Failure,
    Panic,
    Never,
}

struct Hook {
    reply: Reply,
    asked: Mutex<Vec<(PublicKey, ProofChallenge)>>,
    dropped: AtomicBool,
}

struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl AppProof for Hook {
    async fn pairing_proof(
        &self,
        _: PublicKey,
        _: ProofChallenge,
    ) -> Result<Option<PairingProof>, ProofError> {
        unreachable!("a session is not a pairing")
    }

    async fn pairing_proof_settled(&self, _: PublicKey, _: ProofChallenge, _: PairingProofOutcome) {
        unreachable!("a session is not a pairing")
    }

    async fn session_proof(
        &self,
        computer: PublicKey,
        challenge: ProofChallenge,
    ) -> Result<Option<SessionProof>, ProofError> {
        self.asked.lock().unwrap().push((computer, challenge));
        let _dropped = SetOnDrop(&self.dropped);
        match &self.reply {
            Reply::Proof(proof) => Ok(Some(proof.clone())),
            Reply::Nothing => Ok(None),
            Reply::Failure => Err("the key is gone".into()),
            Reply::Panic => panic!("a bug in the app"),
            Reply::Never => std::future::pending().await,
        }
    }
}

fn client(reply: Reply) -> (Arc<Hook>, Arc<Client>) {
    let hook = hook(reply);
    let client = Arc::new(Client::new(MemoryStore::new()).with_proof(hook.clone()));
    (hook, client)
}

fn hook(reply: Reply) -> Arc<Hook> {
    Arc::new(Hook {
        reply,
        asked: Mutex::default(),
        dropped: AtomicBool::default(),
    })
}

pub(super) fn app_attest_hook() -> Arc<dyn AppProof> {
    hook(Reply::Proof(app_attest()))
}

fn app_attest() -> SessionProof {
    SessionProof::AppAttest {
        assertion: vec![0xa2, 1, 2, 3],
    }
}

fn android() -> SessionProof {
    SessionProof::AndroidKey {
        signature: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    }
}

/// Read the computer's plaintext directly, so that nothing can hide what came
/// between hello and the catalog.
#[tokio::test]
async fn session_proof_is_the_first_frame_after_hello_and_before_the_catalog() {
    for proof in [app_attest(), android()] {
        let (hook, client) = client(Reply::Proof(proof.clone()));
        let ((local, leaf_noise), (mut remote, mut noise)) = leaf_transport().await;
        let computer = leaf_noise.peer_static();
        client
            .store_call(move |store| store.pin_peer(computer))
            .await
            .unwrap();
        let opening = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .open_leaf_session(local, leaf_noise, "leaf".into())
                    .await
            }
        });
        exchange_hello(&mut remote, &mut noise, &serving_hello())
            .await
            .unwrap();
        let mut bytes = Vec::new();
        timeout(GUARD, noise.recv_chunk(&mut remote, &mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes, proof.frame().unwrap());
        assert_eq!(
            *hook.asked.lock().unwrap(),
            [(computer, ProofChallenge::session(&noise.handshake_hash()))]
        );

        let mut assembler = FrameAssembler::new(1024 * 1024);
        let next = loop {
            let mut bytes = Vec::new();
            timeout(GUARD, noise.recv_chunk(&mut remote, &mut bytes))
                .await
                .unwrap()
                .unwrap();
            if let Some(frame) = assembler.feed(&bytes).unwrap().into_iter().next() {
                break frame;
            }
        };
        assert!(
            matches!(next.header, FedHeader::Catalog { .. }),
            "{:?}",
            next.header
        );
        opening.abort();
    }
}

/// The computer's own driver: it takes an App Attest proof out of the stream,
/// drops the Android form, and the session installs either way.
#[tokio::test]
async fn session_with_a_proof_installs_like_one_without() {
    for proof in [app_attest(), android()] {
        let (_, client) = client(Reply::Proof(proof.clone()));
        let (opening, mut computer) = LeafPeer::connect(&client).await;
        let event = timeout(GUARD, computer.events.recv())
            .await
            .unwrap()
            .unwrap();
        let received = match event {
            SessionEvent::SessionAssertion { assertion } => SessionProof::AppAttest { assertion },
            SessionEvent::AndroidSessionSignature { signature } => {
                SessionProof::AndroidKey { signature }
            }
            event => panic!("expected the proof first, got {event:?}"),
        };
        assert_eq!(received, proof);
        computer.empty_catalog().await;
        timeout(GUARD, opening).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn session_goes_on_without_a_missing_failed_or_slow_proof() {
    let too_long = SessionProof::AppAttest {
        assertion: vec![0; 16 * 1024],
    };
    for (name, reply, waits) in [
        ("nothing", Reply::Nothing, false),
        ("failure", Reply::Failure, false),
        ("panic", Reply::Panic, false),
        ("too long", Reply::Proof(too_long), false),
        ("never", Reply::Never, true),
    ] {
        let (hook, client) = client(reply);
        let started = Instant::now();
        let (opening, mut computer) = LeafPeer::connect(&client).await;
        // This fails if anything comes before the catalog.
        computer.empty_catalog().await;
        timeout(GUARD, opening).await.unwrap().unwrap().unwrap();
        let took = started.elapsed();
        assert_eq!(took >= Duration::from_secs(2), waits, "{name}: {took:?}");
        assert!(took < Duration::from_secs(3), "{name}: {took:?}");
        assert_eq!(hook.asked.lock().unwrap().len(), 1, "{name}");
        assert!(hook.dropped.load(Ordering::SeqCst), "{name}");
    }
}
