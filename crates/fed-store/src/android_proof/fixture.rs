//! Chains of an Android phone made in a test, what their check gives, and a
//! scripted source of Google's list.

use std::collections::VecDeque;

use fed_core::pairing::SessionProof;

use super::*;
use crate::android_attest::fixture::{self, Case};

/// A serial number in the middle of the test chains.
pub const SERIAL: &str = "5401";
/// Another phone's.
pub const OTHER_SERIAL: &str = "abcdef12";

/// Let `store` accept the chains that these tests make. Without it, only a
/// chain below Google's roots would pass.
pub fn trust_test_chains(store: &FedStore) {
    store
        .management_signals
        .android_proofs()
        .trust_test_app(TestApp {
            package: fixture::PACKAGE,
            digests: vec![fixture::DIGEST],
            roots: Case::factory().roots,
        });
}

/// The chain of a genuine phone for `challenge`, after `change`.
pub fn chain_with(challenge: ProofChallenge, change: impl FnOnce(&mut Case)) -> Vec<Vec<u8>> {
    let mut case = Case::factory();
    case.key().challenge = challenge.as_bytes().to_vec();
    change(&mut case);
    case.encode()
}

pub fn chain(challenge: ProofChallenge) -> Vec<Vec<u8>> {
    chain_with(challenge, |_| {})
}

pub fn unlocked(case: &mut Case) {
    fixture::put(&mut case.key().hardware, 704, fixture::root_of_trust(0, 2));
}

/// The seed of an approval key, which is another key than the release proof's.
pub const APPROVAL_SEED: u8 = 0x5a;
/// The first serial number of [`approval_chain`]. No other chain here has it.
pub const APPROVAL_SERIAL: &str = "a11";
/// The serial number of the second key itself in the chains below.
pub const TAP_SERIAL: &str = "7a09";

/// The certificates that `phone` sends with the approval key of `seed`, after
/// `change`. They aren't valid at the time of the test: the phone shows this
/// chain to computers that it meets months later.
pub fn approval_chain_with(
    phone: PublicKey,
    seed: u8,
    change: impl FnOnce(&mut Case),
) -> Vec<Vec<u8>> {
    let mut case = Case::approval();
    case.key().challenge = ProofChallenge::approval_key(&phone).as_bytes().to_vec();
    case.chain[0].key = seed;
    case.chain[0].serial = vec![0x0a, 0x11];
    change(&mut case);
    case.encode()
}

/// The certificates that `phone` sends with the second key of `seed`, after
/// `change`. They aren't valid at the time of the test either.
pub fn tap_chain_with(phone: PublicKey, seed: u8, change: impl FnOnce(&mut Case)) -> Vec<Vec<u8>> {
    let mut case = Case::tap();
    case.key().challenge = ProofChallenge::tap_key(&phone).as_bytes().to_vec();
    case.chain[0].key = seed;
    case.chain[0].serial = vec![0x7a, 0x09];
    change(&mut case);
    case.encode()
}

/// The key's own serial number and one that the release proof has, too.
pub fn kept_certificates(own: &str) -> KeyCertificates {
    KeyCertificates {
        serials: vec![own.to_owned(), "388".to_owned()],
        security_level: android_attest::SecurityLevel::TrustedEnvironment,
    }
}

/// The signature that the key of [`chain`] makes for a session.
pub fn session_signature(handshake_hash: &[u8; 32]) -> SessionProof {
    SessionProof::AndroidKey {
        signature: fixture::sign(
            fixture::LEAF_SEED,
            ProofChallenge::session(handshake_hash).as_bytes(),
        ),
    }
}

/// What the check of [`chain`] gives when the list decided nothing yet.
pub fn passed(received_ms: u64) -> CheckedProof {
    CheckedProof {
        state: ProofState::Waiting,
        public_key: Some(fixture::leaf_public_key()),
        serials: ["1", SERIAL, "388", "ca11"].map(str::to_owned).to_vec(),
        received_ms,
    }
}

pub fn refused(refusal: Refusal, received_ms: u64) -> CheckedProof {
    CheckedProof {
        state: ProofState::Refused(refusal),
        public_key: None,
        serials: Vec::new(),
        received_ms,
    }
}

pub fn list_json(serials: &[&str]) -> Vec<u8> {
    let entries: serde_json::Map<_, _> = serials
        .iter()
        .map(|serial| {
            (
                (*serial).to_owned(),
                serde_json::json!({"status": "REVOKED"}),
            )
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({ "entries": entries })).unwrap()
}

/// One answer to a fetch. `None` is a server that never answers.
pub type ListAnswer = Option<Result<Vec<u8>, String>>;

/// A source that answers from a script, then repeats the last answer.
pub struct ScriptedList {
    answers: Mutex<VecDeque<ListAnswer>>,
    pub fetches: Mutex<Vec<Instant>>,
}

impl ScriptedList {
    pub fn new(answers: impl IntoIterator<Item = ListAnswer>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().collect()),
            fetches: Mutex::default(),
        })
    }

    pub fn fetches(&self) -> usize {
        lock(&self.fetches).len()
    }
}

#[async_trait::async_trait]
impl KeyListSource for ScriptedList {
    async fn fetch(&self) -> Result<Vec<u8>, String> {
        lock(&self.fetches).push(Instant::now());
        let answer = {
            let mut answers = lock(&self.answers);
            if answers.len() > 1 {
                answers.pop_front().unwrap()
            } else {
                answers.front().cloned().expect("a scripted answer")
            }
        };
        match answer {
            Some(answer) => answer,
            None => std::future::pending().await,
        }
    }
}

/// [`passed`] with another outcome.
pub fn passed_as(state: ProofState, received_ms: u64) -> CheckedProof {
    CheckedProof {
        state,
        ..passed(received_ms)
    }
}

/// [`passed`] with certificates of these serial numbers.
pub fn passed_with_serials(serials: Vec<String>, received_ms: u64) -> CheckedProof {
    CheckedProof {
        serials,
        ..passed(received_ms)
    }
}

/// Let `store` read Google's list from this script. Outside of tests only
/// [`serve`] names a source.
pub fn install_list_source(store: &FedStore, source: Arc<ScriptedList>) {
    proofs(store).install_source(source);
}

/// The daemon's upkeep of the list, without the real source.
pub async fn keep_scripted_list(store: Arc<FedStore>, shutdown: CancellationToken) {
    keep_list(store, shutdown).await;
}
