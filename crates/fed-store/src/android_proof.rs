//! How Callosum uses the check of an Android phone's proof (`android_attest`):
//! what it means for a phone, Google's list of withdrawn keys, and closing the
//! sessions of a phone whose state changes. The certificates of an Android
//! phone's approval key and second key are checked here, too.
//!
//! The list is fetched when either of them arrives and once a day while a
//! paired phone's state depends on it. A computer without such a phone never
//! contacts Google. The request says nothing about the person, the phone or
//! the computer.

pub mod wording;

use std::{
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};

use fed_core::{identity::PublicKey, pairing::ProofChallenge, session::RekeyTrigger, time::now_ms};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::{
    android_attest::{
        self, AndroidAttestError, Attestation, KeyProfile, Refusal, StatusList, StatusListError,
        MAX_STATUS_LIST_BYTES,
    },
    blocking::run_blocking,
    lock_poison::lock,
    release_proof::ReleaseProof,
    store::{FedStore, KeyCertificates, KeyLoss, LostApprovalKey, ProofChange},
};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// A copy older than this is replaced when the list is needed.
const LIST_FRESH_MS: u64 = DAY_MS;
/// A copy older than this decides nothing.
const LIST_USABLE_MS: u64 = 7 * DAY_MS;
/// How long a proof may wait for the first usable copy.
const WAITING_MS: u64 = 30 * DAY_MS;
/// How long the check of a proof, and so the confirmation of a pairing, waits
/// for the list.
const CHECK_WAIT: Duration = Duration::from_secs(5);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_FIRST: Duration = Duration::from_secs(60);
const RETRY_LONGEST: Duration = Duration::from_secs(60 * 60);
/// How often the task looks at the clock while phones depend on the list: a
/// sleeping computer's timers stand still.
const CLOCK_CHECK: Duration = Duration::from_secs(60 * 60);
const KEY_LIST_URL: &str = "https://android.googleapis.com/attestation/status";

/// What an Android phone's proof is worth now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofState {
    Accepted,
    /// Everything is right, but there is no usable copy of the list.
    Waiting,
    Refused(Refusal),
    /// Refused because no usable copy came in [`WAITING_MS`].
    WaitedTooLong,
    /// Accepted once, and one of its certificates was put on the list later.
    Withdrawn,
}

const LIST_TOO_OLD: &str = "list_too_old";

impl ProofState {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Waiting => "waiting",
            Self::Refused(_) | Self::WaitedTooLong => "refused",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub(crate) fn reason(self) -> Option<&'static str> {
        match self {
            Self::Accepted => None,
            Self::Waiting | Self::WaitedTooLong => Some(LIST_TOO_OLD),
            Self::Refused(refusal) => Some(refusal.as_str()),
            Self::Withdrawn => Some(Refusal::Revoked.as_str()),
        }
    }

    pub(crate) fn parse(name: &str, reason: Option<&str>) -> Option<Self> {
        [
            Self::Accepted,
            Self::Waiting,
            Self::WaitedTooLong,
            Self::Withdrawn,
            Self::Refused(Refusal::Unlocked),
            Self::Refused(Refusal::NotHardware),
            Self::Refused(Refusal::Revoked),
            Self::Refused(Refusal::OtherApp),
            Self::Refused(Refusal::Invalid),
        ]
        .into_iter()
        .find(|state| state.name() == name && state.reason() == reason)
    }

    /// `{"state", "reason"}` as the phone and the computer's apps read it.
    pub fn to_json(self) -> serde_json::Value {
        let mut json = serde_json::json!({ "state": self.name() });
        if let Some(reason) = self.reason() {
            json["reason"] = reason.into();
        }
        json
    }

    /// The state that a copy of the list, or none, and the time make of this
    /// one. A decided proof changes only from accepted to withdrawn.
    pub(crate) fn judge(
        self,
        serials: &[String],
        received_ms: u64,
        list: Option<&KeyList>,
        now: u64,
        list_failed: bool,
    ) -> Self {
        match self {
            Self::Accepted if list.is_some_and(|list| list.names_any(serials)) => Self::Withdrawn,
            Self::Waiting => match list.filter(|list| list.usable(now)) {
                None if list_failed && now.saturating_sub(received_ms) > WAITING_MS => {
                    Self::WaitedTooLong
                }
                None => Self::Waiting,
                Some(list) if list.names_any(serials) => Self::Refused(Refusal::Revoked),
                Some(_) => Self::Accepted,
            },
            decided => decided,
        }
    }
}

/// A phone's proof after its check, as a pairing window carries it to the
/// grant. The chain isn't kept: everything but the list was checked when it
/// arrived, and the list needs only the serial numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StagedProof", into = "StagedProof")]
pub struct CheckedProof {
    pub(crate) state: ProofState,
    /// Absent if a check failed before the key was known to be genuine.
    pub(crate) public_key: Option<[u8; 65]>,
    pub(crate) serials: Vec<String>,
    pub(crate) received_ms: u64,
}

impl CheckedProof {
    /// What the check found. Only this crate can write it, so that a proof is
    /// never accepted without its check.
    pub fn state(&self) -> ProofState {
        self.state
    }

    /// The state at the moment of the grant. A window's proof hasn't been
    /// accepted for a phone yet, so one that was put on the list since the
    /// check is refused, not withdrawn.
    pub(crate) fn judge(&self, list: Option<&KeyList>, now: u64) -> ProofState {
        let state = match self.state {
            ProofState::Accepted => ProofState::Waiting,
            state => state,
        };
        state.judge(&self.serials, self.received_ms, list, now, false)
    }
}

#[derive(Serialize, Deserialize)]
struct StagedProof {
    state: String,
    reason: Option<String>,
    public_key: Option<String>,
    serials: Vec<String>,
    received_ms: u64,
}

impl From<CheckedProof> for StagedProof {
    fn from(proof: CheckedProof) -> Self {
        Self {
            state: proof.state.name().into(),
            reason: proof.state.reason().map(Into::into),
            public_key: proof.public_key.map(hex::encode),
            serials: proof.serials,
            received_ms: proof.received_ms,
        }
    }
}

impl TryFrom<StagedProof> for CheckedProof {
    type Error = &'static str;

    fn try_from(staged: StagedProof) -> Result<Self, Self::Error> {
        Ok(Self {
            state: ProofState::parse(&staged.state, staged.reason.as_deref())
                .ok_or("unknown proof state")?,
            public_key: staged
                .public_key
                .map(|key| {
                    hex::decode(key)
                        .ok()
                        .and_then(|key| key.try_into().ok())
                        .ok_or("bad proof key")
                })
                .transpose()?,
            serials: staged.serials,
            received_ms: staged.received_ms,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyListError {
    Unreadable(StatusListError),
    /// Google's list is never empty, so an empty one is a fault.
    Empty,
}

impl std::fmt::Display for KeyListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(error) => write!(f, "unreadable ({error})"),
            Self::Empty => f.write_str("without any entry"),
        }
    }
}

/// One copy of Google's list, and when it was fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyList {
    fetched_ms: u64,
    list: StatusList,
}

impl KeyList {
    pub(crate) fn parse(fetched_ms: u64, json: &[u8]) -> Result<Self, KeyListError> {
        let list = StatusList::parse(json).map_err(KeyListError::Unreadable)?;
        if list == StatusList::default() {
            return Err(KeyListError::Empty);
        }
        Ok(Self { fetched_ms, list })
    }

    pub(crate) fn names_any(&self, serials: &[String]) -> bool {
        serials.iter().any(|serial| self.list.contains(serial))
    }

    /// The age, or `None` for a copy from the future: the clock was changed, so
    /// nobody knows how old it is.
    fn age(&self, now: u64) -> Option<u64> {
        now.checked_sub(self.fetched_ms)
    }

    pub(crate) fn usable(&self, now: u64) -> bool {
        self.age(now).is_some_and(|age| age <= LIST_USABLE_MS)
    }

    /// How long this copy still is fresh; zero if it must be replaced.
    pub(crate) fn fresh_for(&self, now: u64) -> Duration {
        let left = self
            .age(now)
            .map_or(0, |age| LIST_FRESH_MS.saturating_sub(age));
        Duration::from_millis(left)
    }
}

/// Where the list comes from. Only the daemon installs the real one, so
/// nothing else in this program can contact Google.
#[async_trait::async_trait]
pub(crate) trait KeyListSource: Send + Sync {
    /// The list as received. The error is for the log.
    async fn fetch(&self) -> Result<Vec<u8>, String>;
}

pub(crate) struct HttpKeyList {
    client: reqwest::Client,
    url: String,
}

impl HttpKeyList {
    pub(crate) fn new(url: &str, timeout: Duration) -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: cortexkit_fed_client::internet::http_client_builder()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            url: url.to_owned(),
        })
    }
}

#[async_trait::async_trait]
impl KeyListSource for HttpKeyList {
    async fn fetch(&self) -> Result<Vec<u8>, String> {
        // The URL is public, but reqwest's own text would repeat it each time.
        let failed = |error: reqwest::Error| error.without_url().to_string();
        let mut response = self.client.get(&self.url).send().await.map_err(failed)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!("the server answered {}", response.status()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if body.len() + chunk.len() > MAX_STATUS_LIST_BYTES {
                return Err("the list is too large".into());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

/// An open session of a phone, for the case that the phone's state changes.
struct LiveSession {
    peer: PublicKey,
    proof: Weak<ReleaseProof>,
    /// Absent for a share call: its connection ends by itself within minutes.
    rotate: Option<RekeyTrigger>,
}

/// When the next fetch may start after failures.
#[derive(Clone, Copy)]
struct Retry {
    at: Instant,
    delay: Duration,
}

/// What waits for answers signed with approval keys. It has one implementation,
/// `PresenceRegistry` in `fed-runtime`, which this crate can't name.
pub trait WaitingAnswers: Send + Sync {
    /// Hold back every answer, watch and key change until the guard is dropped.
    /// Blocking; it panics on a thread that drives async tasks.
    fn block_answers(&self) -> tokio::sync::MutexGuard<'_, ()>;

    /// A commit that the registry didn't make removed the key of this pairing.
    fn key_lost(&self, peer: PublicKey, pairing_id: String);
}

/// The process's one place for the list and for open sessions. It lives with
/// the store's signals, so that every pairing path reaches it.
#[derive(Default)]
pub struct AndroidProofs {
    source: OnceLock<Arc<dyn KeyListSource>>,
    /// One fetch at a time. Whoever waited finds a fresh copy.
    fetching: tokio::sync::Mutex<()>,
    retry: Mutex<Option<Retry>>,
    sessions: Mutex<Vec<LiveSession>>,
    /// Holds what waits for answers signed with approval keys.
    presence: Mutex<Option<Weak<dyn WaitingAnswers>>>,
    #[cfg(any(test, feature = "fault-hooks"))]
    trusted: OnceLock<TestApp>,
}

/// The app and root of chains made in a test.
#[cfg(any(test, feature = "fault-hooks"))]
pub(crate) struct TestApp {
    pub(crate) package: &'static str,
    pub(crate) digests: Vec<[u8; 32]>,
    pub(crate) roots: Vec<android_attest::TrustedRoot>,
}

impl AndroidProofs {
    pub(crate) fn install_source(&self, source: Arc<dyn KeyListSource>) {
        let _ = self.source.set(source);
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub(crate) fn trust_test_app(&self, app: TestApp) {
        assert!(self.trusted.set(app).is_ok());
    }

    /// Remember an open session, to close it when its phone's state changes.
    pub fn track_session(&self, peer: PublicKey, proof: &Arc<ReleaseProof>, rotate: RekeyTrigger) {
        self.track(peer, proof, Some(rotate));
    }

    /// Remember the proof that a share call runs on, to take it from the call
    /// when its phone's state changes.
    pub fn track_share_call(&self, peer: PublicKey, proof: &Arc<ReleaseProof>) {
        self.track(peer, proof, None);
    }

    fn track(&self, peer: PublicKey, proof: &Arc<ReleaseProof>, rotate: Option<RekeyTrigger>) {
        let mut sessions = lock(&self.sessions);
        sessions.retain(|session| {
            session.proof.strong_count() > 0
                && session.rotate.as_ref().is_none_or(RekeyTrigger::is_live)
        });
        sessions.push(LiveSession {
            peer,
            proof: Arc::downgrade(proof),
            rotate,
        });
    }

    /// Close the phone's sessions after its stored state changed. The proof is
    /// taken from them at once, so nothing carries it any more while a session
    /// drains. They end like at a key rotation, and the phone dials again.
    pub fn state_changed(&self, peer: PublicKey) {
        for session in lock(&self.sessions)
            .iter()
            .filter(|session| session.peer == peer)
        {
            if let Some(proof) = session.proof.upgrade() {
                proof.close();
            }
            if let Some(rotate) = &session.rotate {
                rotate.request();
            }
        }
    }

    pub fn connect_presence(&self, presence: Weak<dyn WaitingAnswers>) {
        *lock(&self.presence) = Some(presence);
    }

    fn presence(&self) -> Option<Arc<dyn WaitingAnswers>> {
        lock(&self.presence).as_ref()?.upgrade()
    }

    /// Run a write that may take approval keys from phones, in order with their
    /// answers: none is accepted with a key that the write already removed.
    /// Blocking; it must not run on a thread that drives async tasks.
    fn in_order_with_answers<T>(&self, write: impl FnOnce() -> T) -> T {
        let presence = self.presence();
        let _guard = presence.as_ref().map(|presence| presence.block_answers());
        write()
    }

    /// The commit took this key from its phone: nothing that was sent to the
    /// phone can be answered any more.
    pub(crate) fn key_lost(&self, key: &LostApprovalKey) {
        tracing::info!(target: "consent", peer_id = %key.peer.fingerprint(),
            reason = key.reason.as_str(),
            "removed the approval key of a phone, because it isn't proven any more");
        if let Some(presence) = self.presence() {
            presence.key_lost(key.peer, key.pairing_id.clone());
        }
    }

    /// Run a write that may replace or delete the phone's proof, and its
    /// approval key with it.
    pub(crate) fn noticing_a_lost_key<T>(
        &self,
        store: &FedStore,
        peer: PublicKey,
        write: impl FnOnce() -> T,
    ) -> T {
        let pairing = || store.android_key_pairing(peer).ok().flatten();
        let before = pairing();
        let result = write();
        if let Some(pairing_id) = before.filter(|before| pairing().as_ref() != Some(before)) {
            self.key_lost(&LostApprovalKey {
                peer,
                pairing_id,
                reason: KeyLoss::Proof,
            });
        }
        result
    }

    /// Run a write that may replace the phone's proof, and close its sessions
    /// if it did. Blocking.
    pub fn closing_sessions<T>(
        &self,
        store: &FedStore,
        peer: PublicKey,
        write: impl FnOnce() -> T,
    ) -> T {
        // A failed read counts as a difference: closing a session costs little.
        let before = store.android_proof(peer);
        let result = self.in_order_with_answers(|| self.noticing_a_lost_key(store, peer, write));
        let unchanged = match (before, store.android_proof(peer)) {
            (Ok(before), Ok(after)) => before == after,
            _ => false,
        };
        if !unchanged {
            self.state_changed(peer);
            // The task that keeps the list may have a phone to serve now.
            store.management_signals.pairing_changed();
        }
        result
    }

    fn verify(
        &self,
        challenge: &ProofChallenge,
        chain: &[Vec<u8>],
        received_ms: u64,
        profile: KeyProfile,
    ) -> Result<android_attest::VerifiedKey, AndroidAttestError> {
        let nothing_listed = StatusList::default();
        let google;
        #[cfg(any(test, feature = "fault-hooks"))]
        let trusted = self.trusted.get();
        #[cfg(any(test, feature = "fault-hooks"))]
        let test = trusted.map(|app| {
            (
                android_attest::ExpectedApp {
                    package: app.package,
                    signing_digests: &app.digests,
                },
                &app.roots[..],
            )
        });
        #[cfg(not(any(test, feature = "fault-hooks")))]
        let test: Option<(
            android_attest::ExpectedApp<'_>,
            &[android_attest::TrustedRoot],
        )> = None;
        let (app, roots) = match test {
            Some(test) => test,
            None => {
                google = android_attest::google_roots()?;
                (android_attest::expected_app(), &google[..])
            }
        };
        android_attest::verify_attestation(&Attestation {
            chain,
            challenge: challenge.as_bytes(),
            app,
            roots,
            now: received_ms / 1000,
            status: &nothing_listed,
            profile,
        })
    }

    fn retry_in(&self) -> Duration {
        lock(&self.retry).map_or(Duration::ZERO, |retry| {
            retry.at.saturating_duration_since(Instant::now())
        })
    }

    fn list_failed(&self) -> bool {
        lock(&self.retry).is_some()
    }

    fn note_fetch(&self, succeeded: bool) {
        let mut retry = lock(&self.retry);
        *retry = (!succeeded).then(|| {
            let delay = retry.map_or(RETRY_FIRST, |last| (last.delay * 2).min(RETRY_LONGEST));
            Retry {
                at: Instant::now() + delay,
                delay,
            }
        });
    }
}

fn proofs(store: &FedStore) -> &AndroidProofs {
    store.management_signals.android_proofs()
}

/// Check the proof that a phone sent while it pairs. `pairing` names the
/// pairing in the log.
pub async fn check(
    store: &Arc<FedStore>,
    challenge: ProofChallenge,
    chain: Vec<Vec<u8>>,
    pairing: &str,
) -> CheckedProof {
    let received_ms = now_ms();
    let verifier = Arc::clone(store);
    let verified = run_blocking("Android proof", move || {
        proofs(&verifier).verify(&challenge, &chain, received_ms, KeyProfile::ReleaseProof)
    })
    .await;
    let refused = |refusal| CheckedProof {
        state: ProofState::Refused(refusal),
        public_key: None,
        serials: Vec::new(),
        received_ms,
    };
    let key = match verified {
        Ok(Ok(key)) => key,
        Ok(Err(error)) => {
            tracing::info!(target: "runtime", pairing, %error,
                "refused an Android proof because a check failed");
            return refused(error.refusal());
        }
        Err(_) => {
            tracing::info!(target: "runtime", pairing,
                "refused an Android proof because its check did not finish");
            return refused(Refusal::Invalid);
        }
    };
    // Only now, so that a phone that is refused anyway causes no request.
    refresh_for_check(store).await;
    let mut proof = CheckedProof {
        state: ProofState::Waiting,
        public_key: Some(key.public_key),
        serials: key.serials,
        received_ms,
    };
    let reader = Arc::clone(store);
    let list = run_blocking("read Google's key list", move || reader.android_key_list())
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    proof.state = proof.judge(list.as_ref(), now_ms());
    tracing::info!(target: "runtime", pairing, state = proof.state.name(),
        reason = proof.state.reason(), security_level = ?key.security_level,
        provisioning = ?key.provisioning, os_version = key.os_version,
        os_patch_level = key.os_patch_level, is_loosely_encoded = key.written_loosely,
        "checked an Android proof");
    proof
}

/// Which of an Android phone's two keys a chain is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestedUse {
    /// Asks the person before every use.
    Approval,
    /// The second key, which asks nobody.
    Tap,
}

impl AttestedUse {
    fn name(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Tap => "second",
        }
    }
}

/// Check the certificates that an Android phone sent with one of its keys:
/// they must be those of `key`, made for this phone and this use, and show
/// whether the key asks the person, as this use demands. Whether Google's list
/// names one of them is decided when the key is stored; the list is fetched here
/// if it's too old. The error is the reason for the phone.
pub async fn check_key_certificates(
    store: &Arc<FedStore>,
    phone: PublicKey,
    usage: AttestedUse,
    key: [u8; 65],
    chain: Vec<Vec<u8>>,
) -> Result<KeyCertificates, &'static str> {
    let verifier = Arc::clone(store);
    let (challenge, profile) = match usage {
        AttestedUse::Approval => (ProofChallenge::approval_key(&phone), KeyProfile::Approval),
        AttestedUse::Tap => (ProofChallenge::tap_key(&phone), KeyProfile::Tap),
    };
    let key_name = usage.name();
    let verified = run_blocking("Android key certificates", move || {
        proofs(&verifier).verify(&challenge, &chain, now_ms(), profile)
    })
    .await;
    let verified = match verified {
        Ok(Ok(verified)) => verified,
        Ok(Err(error)) => {
            tracing::info!(target: "consent", peer_id = %phone.fingerprint(), key_name, %error,
                "refused a key of an Android phone because a check failed");
            return Err(error.approval_refusal());
        }
        Err(_) => {
            tracing::info!(target: "consent", peer_id = %phone.fingerprint(), key_name,
                "refused a key of an Android phone because its check did not finish");
            return Err(Refusal::Invalid.as_str());
        }
    };
    if verified.public_key != key {
        tracing::info!(target: "consent", peer_id = %phone.fingerprint(), key_name,
            "refused a key of an Android phone because its certificates are for another key");
        return Err(Refusal::Invalid.as_str());
    }
    tracing::info!(target: "consent", peer_id = %phone.fingerprint(), key_name,
        security_level = ?verified.security_level, provisioning = ?verified.provisioning,
        os_version = verified.os_version, os_patch_level = verified.os_patch_level,
        is_loosely_encoded = verified.written_loosely,
        "checked the certificates of a key of an Android phone");
    refresh_for_check(store).await;
    Ok(KeyCertificates {
        serials: verified.serials,
        security_level: verified.security_level,
    })
}

/// Get a fresh copy for a chain that just arrived, for [`CHECK_WAIT`] at most.
/// A slower fetch goes on, and its result decides later.
async fn refresh_for_check(store: &Arc<FedStore>) {
    if proofs(store).source.get().is_none() || list_fresh_for(store).await > Duration::ZERO {
        return;
    }
    let fetch = Arc::clone(store);
    let fetch = tokio::spawn(async move { refresh(&fetch, false).await });
    if tokio::time::timeout(CHECK_WAIT, fetch).await.is_err() {
        tracing::info!(target: "runtime",
            "Google's list of withdrawn keys is slow; going on without a newer copy");
    }
}

async fn list_fresh_for(store: &Arc<FedStore>) -> Duration {
    let store = Arc::clone(store);
    run_blocking("age of Google's key list", move || store.android_key_list())
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
        .map_or(Duration::ZERO, |list| list.fresh_for(now_ms()))
}

/// Fetch the list unless somebody else just did, store it, and close the
/// sessions of every phone whose state it changed.
///
/// A proof that just arrived tries at once; the regular upkeep waits its turn
/// after a failure.
async fn refresh(store: &Arc<FedStore>, waits_after_failure: bool) {
    let proofs = proofs(store);
    let Some(source) = proofs.source.get() else {
        return;
    };
    let _one_at_a_time = proofs.fetching.lock().await;
    if list_fresh_for(store).await > Duration::ZERO
        || (waits_after_failure && !proofs.retry_in().is_zero())
    {
        return;
    }
    let installed = match source.fetch().await {
        Ok(json) => {
            let store = Arc::clone(store);
            run_blocking("store Google's key list", move || {
                let changes = store
                    .management_signals
                    .android_proofs()
                    .in_order_with_answers(|| store.android_install_list(&json, now_ms()))?;
                close_changed(&store, &changes);
                Ok::<_, cortexkit_store::StoreError>(())
            })
            .await
            .map_err(|error| error.to_string())
            .and_then(|stored| stored.map_err(|error| error.to_string()))
        }
        Err(error) => Err(error),
    };
    proofs.note_fetch(installed.is_ok());
    match installed {
        Ok(()) => tracing::info!(target: "runtime", "loaded Google's list of withdrawn keys"),
        Err(error) => tracing::warn!(target: "runtime", %error,
            "could not load Google's list of withdrawn keys, keeping the old copy"),
    }
}

/// Runs right after the commit, before anything else is awaited.
fn close_changed(store: &FedStore, changes: &[ProofChange]) {
    for change in changes {
        proofs(store).state_changed(change.peer);
        tracing::info!(target: "runtime", peer_id = %change.peer.fingerprint(),
            state = change.state.name(), reason = change.state.reason(),
            "the Android proof of a device has a new state");
    }
}

/// Fetch from Google, and keep the list as long as a phone needs it. The
/// daemon's only caller of the real address.
pub async fn serve(store: Arc<FedStore>, shutdown: CancellationToken) {
    match HttpKeyList::new(KEY_LIST_URL, FETCH_TIMEOUT) {
        Ok(source) => proofs(&store).install_source(Arc::new(source)),
        Err(error) => {
            tracing::warn!(target: "runtime", %error,
                "Google's list of withdrawn keys can't be loaded");
        }
    }
    keep_list(store, shutdown).await;
}

pub(crate) async fn keep_list(store: Arc<FedStore>, shutdown: CancellationToken) {
    // Every pairing and unpairing sends this signal.
    let mut pairings = store.management_signals.subscribe_pairing();
    loop {
        pairings.borrow_and_update();
        let judged = Arc::clone(&store);
        let upkeep = run_blocking("Android proof upkeep", move || {
            proofs(&judged)
                .in_order_with_answers(|| {
                    judged.android_upkeep(now_ms(), proofs(&judged).list_failed())
                })
                .inspect(|done| close_changed(&judged, &done.changes))
        })
        .await
        .unwrap_or_else(|_| Ok(Default::default()))
        .unwrap_or_else(|error| {
            tracing::warn!(target: "runtime", %error, "could not review Android proofs");
            Default::default()
        });
        let wait = if upkeep.needed && proofs(&store).source.get().is_some() {
            let wait = upkeep.fresh_for.max(proofs(&store).retry_in());
            if wait.is_zero() {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = refresh(&store, true) => {}
                }
                continue;
            }
            wait.min(CLOCK_CHECK)
        } else {
            CLOCK_CHECK
        };
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
            changed = pairings.changed() => if changed.is_err() { return; },
        }
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
pub mod fixture;
#[cfg(test)]
#[path = "android_proof_tests.rs"]
mod tests;
