//! Pairing with a computer by scanning its QR code (fed-wire §3.6).

use std::{
    collections::HashSet,
    future::ready,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use fed_core::{
    identity::{IdentityProvider, ProviderError, PublicKey},
    pairing::{
        confirmation_words, PairingVerdict, ProofChallenge, QrError, QrPayload, VerdictReader,
    },
    session::send_standalone_frame_bounded,
    transport::{initiate_qr_pairing, NoiseSession, RecordReader, TransportError},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::{sleep_until, Instant},
};

use crate::{
    dial::connect_direct_socket,
    proof::{make_pairing_proof, AppProof, PairingProofOutcome},
    ClientStore,
};

/// How long the phone waits for a result after the handshake. The computer
/// decides within 120 s and then needs a moment to send it.
const RESULT_WAIT: Duration = Duration::from_secs(130);

/// What [`pair_by_qr`] needs.
pub struct QrPairing<S> {
    /// The scanned text, unchanged.
    pub scan: String,
    /// The app's key. Its device must be signed in to the computer's account.
    pub identity: Arc<dyn IdentityProvider>,
    /// Where the computer's key is saved after a grant.
    pub store: Arc<S>,
    /// Addresses such as `192.0.2.1:9444` that the app knows from elsewhere, for
    /// example from the local network. They're tried after those in the code.
    pub addresses: Vec<String>,
    /// Proves that the app is a genuine release build, or `None`.
    pub proof: Option<Arc<dyn AppProof>>,
}

/// What the app can show while [`pair_by_qr`] runs.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QrPairingProgress {
    /// The code is valid and the computer is being dialed.
    Connecting {
        /// The computer's name from the code, safe to display. It may be empty,
        /// and it isn't verified.
        computer_name: String,
    },
    /// The computer answered, and the app's proof is being made. The words
    /// follow in 15 s at most.
    MakingProof,
    /// Show these words. The person types them on the computer.
    Words([&'static str; 4]),
}

/// The computer that a pairing by QR code added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedComputer {
    /// Its static key, which is now pinned in the store.
    pub key: PublicKey,
    /// Its name from the code, safe to display. It may be empty.
    pub name: String,
    /// The address that answered.
    pub address: String,
}

/// How a pairing by QR code ended. Only `Paired` saved anything.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QrPairingResult {
    /// The computer granted, and its key is saved.
    Paired(PairedComputer),
    /// Somebody declined on the computer, or typed other words.
    Declined,
    /// The code is too old, a newer one replaced it, or nobody typed the words
    /// in time. The phone's clock decides whether a scanned code is too old.
    Expired,
    /// Something answered at an address, but no pairing came of it. A wrong or
    /// used code, a phone that isn't in the computer's account, and a lost
    /// connection look the same on purpose.
    NoAnswer,
    /// None of the addresses could be reached from this network.
    NoNetworkPath,
    /// The scanned text isn't one of our pairing codes.
    NotAPairingCode,
    /// The code comes from a newer version than this app understands.
    NewerVersion,
    /// The pairing failed for a reason that the person can't influence.
    Failed(QrPairingFailure),
}

/// A fault that ended a pairing by QR code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QrPairingFailure {
    /// The computer sent something that isn't allowed in a pairing.
    Protocol,
    /// The computer granted, but its key couldn't be saved here. Pairing again
    /// repairs it.
    Store,
    /// The app's own key couldn't be used.
    Identity(ProviderError),
}

/// Pair with the computer whose code was scanned.
///
/// The addresses are tried one after the other. The first computer that proves
/// it made this code gets the app's proof, if there is a hook, and only then are
/// the words reported: a proof that arrives after the person has confirmed is
/// lost. The connection stays open until the computer's result, for 130 s at
/// most.
///
/// Dropping the returned future cancels the pairing: the connection closes, and
/// the computer ends its attempt. A code works only once, so after any end that
/// followed `Words` the computer must show a new one.
///
/// `progress` is called in order from the task that polls this future. It must
/// return quickly.
pub async fn pair_by_qr<S: ClientStore>(
    request: QrPairing<S>,
    progress: impl Fn(QrPairingProgress) + Send + Sync,
) -> QrPairingResult {
    let code = match read_code(&request.scan, unix_now()) {
        Ok(code) => code,
        Err(result) => return result,
    };
    let name = code.display_name();
    progress(QrPairingProgress::Connecting {
        computer_name: name.clone(),
    });
    let (stream, noise, address) = match dial(&request, &code).await {
        Ok(connected) => connected,
        Err(result) => return result,
    };
    let computer = PairedComputer {
        key: code.computer_key,
        name,
        address,
    };
    ceremony(
        stream,
        noise,
        computer,
        request.store,
        request.proof,
        progress,
    )
    .await
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |now| now.as_secs())
}

fn read_code(scan: &str, now_unix: u64) -> Result<QrPayload, QrPairingResult> {
    // A newer code may be longer or built differently, so look at the version
    // in its prefix before anything else is judged.
    let newer = scan
        .strip_prefix("ckpair:")
        .and_then(|rest| rest.split_once('/'))
        .and_then(|(version, _)| version.parse::<u32>().ok())
        .is_some_and(|version| version > 1);
    if newer {
        return Err(QrPairingResult::NewerVersion);
    }
    QrPayload::parse(scan, now_unix).map_err(|error| match error {
        QrError::PastExpiry => QrPairingResult::Expired,
        QrError::BadVersion => QrPairingResult::NewerVersion,
        _ => QrPairingResult::NotAPairingCode,
    })
}

/// The one place that decides how the addresses are tried.
async fn dial<S>(
    request: &QrPairing<S>,
    code: &QrPayload,
) -> Result<(TcpStream, NoiseSession, String), QrPairingResult> {
    let mut reached = false;
    let mut tried = HashSet::new();
    let hints = code.hints.iter().map(ToString::to_string);
    for address in hints.chain(request.addresses.iter().cloned()) {
        if !tried.insert(address.clone()) {
            continue;
        }
        let mut stream = match connect_direct_socket(&address, ready(true)).await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::debug!(target: "fed_client", %address, "QR pairing address failed: {error}");
                continue;
            }
        };
        reached = true;
        // The computer saves the claim before it answers. Leaving early would
        // spend the code, so this waits for the full handshake limit and not
        // for the shorter one of an ordinary dial.
        match initiate_qr_pairing(
            &mut stream,
            Arc::clone(&request.identity),
            code.computer_key,
            &code.secret,
        )
        .await
        {
            Ok(noise) => return Ok((stream, noise, address)),
            Err(TransportError::Provider(error)) => {
                return Err(QrPairingResult::Failed(QrPairingFailure::Identity(error)))
            }
            Err(error) => {
                tracing::debug!(target: "fed_client", %address, "QR pairing handshake failed: {error}");
            }
        }
    }
    Err(if reached {
        QrPairingResult::NoAnswer
    } else {
        QrPairingResult::NoNetworkPath
    })
}

/// How the session ended, before the app and the store know about it.
enum End {
    Verdict(PairingVerdict),
    Silence,
    Violation,
}

struct Session<T> {
    stream: T,
    noise: NoiseSession,
    records: RecordReader,
    verdict: VerdictReader,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Session<T> {
    /// Read until the session ends. May be dropped and called again.
    async fn end(&mut self) -> End {
        let mut plaintext = Vec::new();
        loop {
            if let Err(error) = self
                .records
                .recv_chunk(&mut self.noise, &mut self.stream, &mut plaintext)
                .await
            {
                tracing::debug!(target: "fed_client", "QR pairing connection ended: {error}");
                return End::Silence;
            }
            let read = self.verdict.feed(&plaintext);
            plaintext.clear();
            match read {
                Ok(None) => {}
                Ok(Some(verdict)) => return End::Verdict(verdict),
                Err(_) => return End::Violation,
            }
        }
    }
}

/// Everything after message 2.
pub(crate) async fn ceremony<S: ClientStore, T: AsyncRead + AsyncWrite + Unpin>(
    stream: T,
    noise: NoiseSession,
    computer: PairedComputer,
    store: Arc<S>,
    proof: Option<Arc<dyn AppProof>>,
    progress: impl Fn(QrPairingProgress) + Send + Sync,
) -> QrPairingResult {
    let deadline = Instant::now() + RESULT_WAIT;
    let handshake_hash = noise.handshake_hash();
    let mut session = Session {
        stream,
        noise,
        records: RecordReader::new(),
        verdict: VerdictReader::default(),
    };
    let mut settlement = None;
    let end = 'end: {
        if let Some(hook) = &proof {
            progress(QrPairingProgress::MakingProof);
            let made = tokio::select! {
                biased;
                end = session.end() => break 'end end,
                made = make_pairing_proof(
                    hook,
                    computer.key,
                    ProofChallenge::qr_pairing(&handshake_hash),
                    deadline,
                ) => made,
            };
            if let Some((frame, duty)) = made {
                settlement.insert(duty).sending();
                if send_standalone_frame_bounded(
                    &mut session.stream,
                    &mut session.noise,
                    &frame,
                    deadline,
                )
                .await
                .is_err()
                {
                    break 'end End::Silence;
                }
            }
        }
        progress(QrPairingProgress::Words(confirmation_words(
            &handshake_hash,
        )));
        tokio::select! {
            biased;
            end = session.end() => end,
            () = sleep_until(deadline) => End::Silence,
        }
    };
    if let Some(settlement) = settlement {
        settlement
            .settle(match end {
                End::Verdict(PairingVerdict::Granted) => PairingProofOutcome::Accepted,
                End::Verdict(_) => PairingProofOutcome::Refused,
                End::Silence | End::Violation => PairingProofOutcome::Unknown,
            })
            .await;
    }
    match end {
        End::Verdict(PairingVerdict::Granted) => save(store, computer).await,
        End::Verdict(PairingVerdict::Declined) => QrPairingResult::Declined,
        End::Verdict(PairingVerdict::Expired) => QrPairingResult::Expired,
        End::Silence => QrPairingResult::NoAnswer,
        End::Violation => QrPairingResult::Failed(QrPairingFailure::Protocol),
    }
}

async fn save<S: ClientStore>(store: Arc<S>, computer: PairedComputer) -> QrPairingResult {
    let key = computer.key;
    let saved = tokio::task::spawn_blocking(move || store.pin_peer(key)).await;
    let error = match saved {
        Ok(Ok(())) => return QrPairingResult::Paired(computer),
        Ok(Err(error)) => error.to_string(),
        Err(error) => error.to_string(),
    };
    tracing::error!(target: "fed_client", computer = %key.fingerprint(),
        "the computer granted the pairing, but its key couldn't be saved: {error}");
    QrPairingResult::Failed(QrPairingFailure::Store)
}
