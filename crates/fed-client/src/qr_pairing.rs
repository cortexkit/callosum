//! Pairing with a computer by scanning its QR code (fed-wire §3.6).

use std::{
    collections::HashSet,
    fmt::Display,
    future::{ready, Future},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use fed_core::{
    identity::{CloudSigner, IdentityProvider, ProviderError, PublicKey},
    pairing::{
        confirmation_words, display_safe, PairingVerdict, ProofChallenge, QrError, QrPayload,
        VerdictReader,
    },
    rdv::{lower_pubkey_initiates, PipeSide},
    remote_pair::Decision,
    session::send_standalone_frame_bounded,
    transport::{initiate_qr_pairing, NoiseSession, RecordReader, TransportError},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, Notify},
    time::{sleep, sleep_until, timeout, Instant},
};

use crate::{
    control::{RegistryStore, RelayControlError, RelayControlHandle},
    dial::{
        connect_through, request_leaf_relay_grant, DialError, DirectConnector, DirectStream,
        TcpConnector,
    },
    proof::{make_pairing_proof, AppProof, PairingProofOutcome, ProofSettlement},
    relay_pipe::open_relay_pipe,
    remote_pairing::registry_target,
    ClientStore, RelayDialError, StoreError,
};

/// How long the phone waits for a result after the handshake. The computer
/// decides within 120 s and then needs a moment to send it.
const RESULT_WAIT: Duration = Duration::from_secs(130);
/// How long the direct addresses have to themselves. In the same network one of
/// them has answered by then, so no relay is opened. Elsewhere nobody waits for
/// dead addresses to time out.
const RELAY_HEAD_START: Duration = Duration::from_secs(1);
/// How long the relay's pipe may take to open after the grant. A computer that
/// doesn't show a code any more never takes its end of the pipe, and the grant
/// stays valid for a minute. The person shouldn't look at "Connecting" for that
/// long.
const PIPE_WAIT: Duration = Duration::from_secs(15);

/// What [`PairedComputer::address`] says when the pairing went over the
/// account's relay.
pub const RELAY_ADDRESS: &str = "relay";

/// What [`pair_by_qr`] needs.
pub struct QrPairing<S> {
    /// The scanned text, unchanged.
    pub scan: String,
    /// The app's key. Its device must be signed in to the computer's account.
    pub identity: Arc<dyn IdentityProvider>,
    /// Holds the account's signed device list, and gets the computer's key.
    pub store: Arc<S>,
    /// Selects the account's device list in the store; see
    /// [`account_binding_for_pin`](crate::control::account_binding_for_pin).
    pub account_binding: String,
    /// Addresses such as `192.0.2.1:9444` that the app knows from elsewhere, for
    /// example from the local network. They're tried after those in the code.
    pub addresses: Vec<String>,
    /// The account connection, which asks for a relay, and this device's signing
    /// key. With them the pairing also works where no address of the computer can
    /// be reached. `None` tries only the addresses.
    ///
    /// It takes a device whose key sorts lower than the computer's, because only
    /// that one may open a relay. A key from
    /// [`generate_for_app`](fed_core::identity::DeviceKeypair::generate_for_app)
    /// always does. With another key the relay is left out.
    pub relay: Option<(RelayControlHandle, Arc<dyn CloudSigner>)>,
    /// Proves that the app is a genuine release build, or `None`.
    pub proof: Option<Arc<dyn AppProof>>,
}

/// What the app can show while [`pair_by_qr`] runs.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QrPairingProgress {
    /// The code is valid, it belongs to a computer of this account, and the
    /// computer is being dialed, at its addresses and over the relay.
    Connecting {
        /// The computer's name from the account's device list, safe to display.
        computer_name: String,
    },
    /// The computer answered, and the app's proof is being made. The words
    /// follow in 15 s at most.
    MakingProof,
    /// Show these words. The person types them on the computer.
    Words([&'static str; 4]),
}

/// The computer that granted a pairing by QR code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedComputer {
    /// Its static key.
    pub key: PublicKey,
    /// Its name from the account's device list, safe to display.
    pub name: String,
    /// The address that answered, or [`RELAY_ADDRESS`] if the pairing went over
    /// the account's relay. An app that keeps it to dial the computer later must
    /// leave that one out, because it is no address.
    /// [`direct_addresses`](fed_core::rdv::direct_addresses) does so.
    pub address: String,
}

impl PairedComputer {
    pub(crate) fn cause_target(&self) -> fed_core::causes::Value {
        fed_core::causes::target(&self.key.fingerprint(), Some(&self.name))
    }
}

/// How a pairing by QR code ended. Only `Paired` saved a computer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QrPairingResult {
    /// The computer granted, the person confirmed it, and its key is saved.
    Paired(PairedComputer),
    /// The computer was already paired and granted again. This happens with a
    /// code that a computer shows only to get this app's proof, and when the
    /// person pairs this device a second time. Nothing new was saved. A session
    /// that is already open doesn't have the new proof, and after a second
    /// pairing the computer ends it, so connect again.
    Proved(PairedComputer),
    /// The computer granted, but the person didn't confirm that it accepted the
    /// words. Nothing was saved. The code may be a fake. If it wasn't, the
    /// computer lists this device as paired, and pairing again repairs that.
    NotConfirmed,
    /// The code's computer isn't in this account's device list, or doesn't
    /// accept devices. It wasn't dialed.
    NotInAccount,
    /// This device has no list of its account's devices yet, so it can't check
    /// the code. Nothing was dialed. Connect to the account and try again.
    NotReady,
    /// Somebody declined on the computer, or typed other words. Or the words
    /// were right and the computer couldn't pair this device, for example because
    /// it left the account meanwhile. Only the computer says which it was.
    Declined,
    /// The code is too old, a newer one replaced it, or nobody typed the words
    /// in time. The phone's clock decides whether a scanned code is too old.
    Expired,
    /// Something answered at an address or took the relay's pipe, but no pairing
    /// came of it. A wrong or used code, a phone that isn't in the computer's
    /// account, and a lost connection look the same on purpose.
    NoAnswer,
    /// The computer isn't connected to the account right now, and nothing
    /// answered at any of the addresses. It may be off or asleep, or have no
    /// internet.
    ComputerOffline,
    /// No connection could be opened: neither to any of the addresses, nor over
    /// the relay. The relay needs [`QrPairing::relay`], a computer that is
    /// connected to the account and shows a code, and a key of this device that
    /// sorts lower than the computer's.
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
    /// The device list couldn't be read, or the computer's key couldn't be
    /// saved after a grant. Pairing again repairs the second: the computer lists
    /// this device as paired by then, and a new pairing replaces that one.
    Store,
    /// The app's own key couldn't be used.
    Identity(ProviderError),
}

impl QrPairingResult {
    /// Explains an unsuccessful QR pairing. Some replies deliberately don't
    /// distinguish among causes; the target's watch can say more.
    pub fn cause(&self, target: Option<&PairedComputer>) -> Option<fed_core::causes::Cause> {
        use fed_core::causes;
        Some(match self {
            Self::Paired(_) | Self::Proved(_) => return None,
            Self::NotConfirmed => causes::pairing_not_confirmed(),
            Self::NotInAccount => causes::code_not_from_account(),
            Self::NotReady => causes::device_list_missing(),
            Self::Declined => causes::pairing_failed(),
            Self::Expired => causes::code_expired(),
            Self::NoAnswer => causes::pairing_unanswered(),
            Self::ComputerOffline => causes::computer_away(target?.cause_target(), None),
            Self::NoNetworkPath => causes::no_way_to_computer(),
            Self::NotAPairingCode => causes::code_unknown(),
            Self::NewerVersion => causes::code_too_new(),
            Self::Failed(QrPairingFailure::Identity(_)) => causes::device_key_unusable(),
            Self::Failed(_) => causes::pairing_failed(),
        })
    }
}

/// Pair with the computer whose code was scanned.
///
/// A code proves nothing about who made it. A fake one leads to the faker's
/// computer, which grants anything. Two checks protect against that:
///
/// - The code's key must be a computer in this account's signed device list.
///   Otherwise nothing is dialed.
/// - A grant is a question, not an answer. After it, `confirm` asks the person
///   whether the computer accepted the words they typed there. With a fake code
///   their own computer never asked for words. Only [`Decision::Confirm`] saves
///   the computer. Return `Decline` for a no, a dismissed question or an error.
///   There is no time limit: the computer has already closed the connection.
///
/// A computer that is already paired gets no question, because the handshake
/// completes only with the computer that holds the paired key.
///
/// The addresses are tried one after the other. With [`QrPairing::relay`], the
/// account's relay is tried beside them, from 1 s after the start or as soon as
/// no address is left. So the two devices need not share a network, as long as
/// both are connected to the account. A way that fails, or on which something
/// other than the computer answers, doesn't rule out the other one. Only one
/// handshake runs at a time, because the first one that reaches the computer
/// uses up the code.
///
/// The first computer that proves it made this code gets the app's proof, if
/// [`QrPairing::proof`] is set, and only then are the words reported: a proof
/// that arrives after the person has typed them is lost. The connection stays
/// open until the computer's result, for 130 s at most.
///
/// Dropping the returned future cancels the pairing on both ways and saves
/// nothing, unless `confirm` has already returned `Confirm`. A code works only
/// once, so after any end that followed `Words` the computer must show a new one.
///
/// `progress` is called in order from the task that polls this future. It must
/// return quickly.
pub async fn pair_by_qr<S: RegistryStore, C: Future<Output = Decision> + Send>(
    request: QrPairing<S>,
    progress: impl Fn(QrPairingProgress) + Send + Sync,
    confirm: impl FnOnce(PairedComputer) -> C + Send,
) -> QrPairingResult {
    pair_through(&TcpConnector, request, progress, confirm).await
}

/// [`pair_by_qr`] with another way to reach direct addresses, for tests.
pub(crate) async fn pair_through<S: RegistryStore, C: Future<Output = Decision> + Send>(
    connector: &dyn DirectConnector,
    request: QrPairing<S>,
    progress: impl Fn(QrPairingProgress) + Send + Sync,
    confirm: impl FnOnce(PairedComputer) -> C + Send,
) -> QrPairingResult {
    let code = match read_code(&request.scan, unix_now()) {
        Ok(code) => code,
        Err(result) => return result,
    };
    let (name, already_paired) = match account_computer(&request, code.computer_key).await {
        Ok(computer) => computer,
        Err(result) => return result,
    };
    progress(QrPairingProgress::Connecting {
        computer_name: name.clone(),
    });
    let dialer = Dialer {
        request: &request,
        code: &code,
        connector,
        handshake: Mutex::new(()),
    };
    let Connected {
        stream,
        noise,
        address,
    } = match dialer.dial().await {
        Ok(connected) => connected,
        Err(result) => return result,
    };
    let ceremony = Ceremony {
        computer: PairedComputer {
            key: code.computer_key,
            name,
            address,
        },
        already_paired,
        store: request.store,
        proof: request.proof,
    };
    ceremony.run(stream, noise, progress, confirm).await
}

/// Look the code's key up in the account's signed device list. Returns the
/// computer's name there and whether it is already paired.
async fn account_computer<S: RegistryStore>(
    request: &QrPairing<S>,
    computer: PublicKey,
) -> Result<(String, bool), QrPairingResult> {
    let store = Arc::clone(&request.store);
    let binding = request.account_binding.clone();
    let own = request.identity.public_key();
    let read = tokio::task::spawn_blocking(move || -> Result<_, StoreError> {
        // The list always contains the device that received it.
        if store.registry_row(&binding, own)?.is_none() {
            return Ok(Err(QrPairingResult::NotReady));
        }
        if store.is_tombstoned(computer)? {
            return Ok(Err(QrPairingResult::NotInAccount));
        }
        let listed = store
            .registry_row(&binding, computer)?
            .and_then(|row| registry_target(computer, row));
        Ok(match listed {
            Some(listed) => Ok((display_safe(&listed.name), store.is_pinned(computer)?)),
            None => Err(QrPairingResult::NotInAccount),
        })
    })
    .await;
    let error = match read {
        Ok(Ok(found)) => return found,
        Ok(Err(error)) => error.to_string(),
        Err(error) => error.to_string(),
    };
    tracing::error!(target: "fed_client", peer_id = %computer.fingerprint(), %error, "the account's device list couldn't be read for a pairing");
    Err(QrPairingResult::Failed(QrPairingFailure::Store))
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

/// A connection to the computer whose handshake proved that it made the code.
struct Connected {
    stream: DirectStream,
    noise: NoiseSession,
    address: String,
}

/// The one place that decides which ways to the computer are tried, and when.
struct Dialer<'a, S> {
    request: &'a QrPairing<S>,
    code: &'a QrPayload,
    connector: &'a dyn DirectConnector,
    /// Held during a handshake, by whichever way does it. The computer marks the
    /// code as used before it answers, so of two handshakes at once the one that
    /// is thrown away could be the one that used the code. The lock is fair: a
    /// pipe that waits has its turn before the next address does.
    handshake: Mutex<()>,
}

impl<S> Dialer<'_, S> {
    /// Try the direct addresses, and the relay beside them. The first completed
    /// handshake wins, and returning drops the other way with whatever it was
    /// opening. An error is the result of the pairing.
    async fn dial(&self) -> Result<Connected, QrPairingResult> {
        let no_address_left = Notify::new();
        let direct = async {
            let ended = self.direct().await;
            no_address_left.notify_one();
            ended
        };
        let relay = async {
            tokio::select! {
                biased;
                () = no_address_left.notified() => {}
                () = sleep(RELAY_HEAD_START) => {}
            }
            self.relay().await
        };
        tokio::pin!(direct, relay);
        let (ended, other) = tokio::select! {
            biased;
            ended = &mut direct => match ended {
                Err(ended) => (ended, relay.await),
                connected => return connected,
            },
            ended = &mut relay => match ended {
                Err(ended) => (ended, direct.await),
                connected => return connected,
            },
        };
        other.map_err(|other| {
            if says_more(&other) > says_more(&ended) {
                other
            } else {
                ended
            }
        })
    }

    async fn direct(&self) -> Result<Connected, QrPairingResult> {
        let mut result = QrPairingResult::NoNetworkPath;
        let mut tried = HashSet::new();
        let hints = self.code.hints.iter().map(ToString::to_string);
        for address in hints.chain(self.request.addresses.iter().cloned()) {
            if !tried.insert(address.clone()) {
                continue;
            }
            let stream = match connect_through(self.connector, &address).await {
                Ok(stream) => stream,
                Err(error) => {
                    log_no_connection(&address, &error);
                    continue;
                }
            };
            match self.shake_hands(stream, address).await {
                Err(QrPairingResult::NoAnswer) => result = QrPairingResult::NoAnswer,
                ended => return ended,
            }
        }
        Err(result)
    }

    async fn relay(&self) -> Result<Connected, QrPairingResult> {
        let computer = self.code.computer_key;
        let failed = |error: &dyn Display| {
            log_no_connection(RELAY_ADDRESS, error);
            QrPairingResult::NoNetworkPath
        };
        let Some((control, signer)) = &self.request.relay else {
            return Err(QrPairingResult::NoNetworkPath);
        };
        let identity = &self.request.identity;
        if !lower_pubkey_initiates(identity.public_key(), computer) {
            return Err(failed(&"this device's key isn't the lower one"));
        }
        let ticket = request_leaf_relay_grant(control, computer, || ready(true))
            .await
            .map_err(|error| {
                let result = failed(&error);
                match error {
                    DialError::Grant(RelayControlError::Refused { code, .. })
                        if code == "target_offline" =>
                    {
                        QrPairingResult::ComputerOffline
                    }
                    _ => result,
                }
            })?;
        if ticket.grant().side != PipeSide::A {
            return Err(failed(&"the grant is for the other side of the pipe"));
        }
        let opening = open_relay_pipe(
            identity.as_ref(),
            signer.as_ref(),
            computer,
            &ticket,
            |_| {},
        );
        let pipe = match timeout(PIPE_WAIT, opening).await {
            Ok(Ok(pipe)) => pipe,
            Ok(Err(RelayDialError::PopProvider(error))) => {
                return Err(QrPairingResult::Failed(QrPairingFailure::Identity(error)))
            }
            Ok(Err(error)) => return Err(failed(&error)),
            Err(_) => return Err(failed(&"the computer didn't take its end of the pipe")),
        };
        self.shake_hands(Box::new(pipe), RELAY_ADDRESS.into()).await
    }

    /// `NoAnswer` means that another way may still work.
    async fn shake_hands(
        &self,
        mut stream: DirectStream,
        address: String,
    ) -> Result<Connected, QrPairingResult> {
        let _only_one = self.handshake.lock().await;
        // The computer marks the code as used before it answers. Leaving early
        // would waste the code, so this waits for the full handshake limit and not
        // for the shorter one of an ordinary dial.
        let shaken = initiate_qr_pairing(
            &mut stream,
            Arc::clone(&self.request.identity),
            self.code.computer_key,
            &self.code.secret,
        )
        .await;
        match shaken {
            Ok(noise) => Ok(Connected {
                stream,
                noise,
                address,
            }),
            Err(TransportError::Provider(error)) => {
                Err(QrPairingResult::Failed(QrPairingFailure::Identity(error)))
            }
            Err(error) => {
                tracing::debug!(target: "fed_client", %address, %error, "QR pairing handshake failed");
                Err(QrPairingResult::NoAnswer)
            }
        }
    }
}

/// Which of two failed ways to report: the one with the higher number.
fn says_more(failure: &QrPairingResult) -> u8 {
    match failure {
        QrPairingResult::NoNetworkPath => 0,
        QrPairingResult::ComputerOffline => 1,
        QrPairingResult::NoAnswer => 2,
        // The app's own key is something to repair, so it isn't hidden behind
        // what the network did.
        _ => 3,
    }
}

fn log_no_connection(address: &str, error: &dyn Display) {
    tracing::debug!(target: "fed_client", %address, %error, "QR pairing address failed");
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
                tracing::debug!(target: "fed_client", %error, "QR pairing connection ended");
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
pub(crate) struct Ceremony<S> {
    pub(crate) computer: PairedComputer,
    pub(crate) already_paired: bool,
    pub(crate) store: Arc<S>,
    pub(crate) proof: Option<Arc<dyn AppProof>>,
}

impl<S: ClientStore> Ceremony<S> {
    pub(crate) async fn run<T, C>(
        self,
        stream: T,
        noise: NoiseSession,
        progress: impl Fn(QrPairingProgress) + Send + Sync,
        confirm: impl FnOnce(PairedComputer) -> C + Send,
    ) -> QrPairingResult
    where
        T: AsyncRead + AsyncWrite + Unpin,
        C: Future<Output = Decision> + Send,
    {
        let mut settlement = None;
        let end = self
            .exchange(stream, noise, progress, &mut settlement)
            .await;
        let (outcome, result) = match end {
            End::Verdict(PairingVerdict::Granted) => {
                return self.granted(settlement, confirm).await
            }
            End::Verdict(PairingVerdict::Declined) => {
                (PairingProofOutcome::Refused, QrPairingResult::Declined)
            }
            End::Verdict(PairingVerdict::Expired) => {
                (PairingProofOutcome::Refused, QrPairingResult::Expired)
            }
            End::Silence => (PairingProofOutcome::Unknown, QrPairingResult::NoAnswer),
            End::Violation => (
                PairingProofOutcome::Unknown,
                QrPairingResult::Failed(QrPairingFailure::Protocol),
            ),
        };
        settle(settlement, outcome).await;
        result
    }

    /// Send the proof, report the words and wait for the end. The connection is
    /// closed when this returns.
    async fn exchange<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: T,
        noise: NoiseSession,
        progress: impl Fn(QrPairingProgress) + Send + Sync,
        settlement: &mut Option<ProofSettlement>,
    ) -> End {
        let deadline = Instant::now() + RESULT_WAIT;
        let handshake_hash = noise.handshake_hash();
        let mut session = Session {
            stream,
            noise,
            records: RecordReader::new(),
            verdict: VerdictReader::default(),
        };
        if let Some(hook) = &self.proof {
            progress(QrPairingProgress::MakingProof);
            let made = tokio::select! {
                biased;
                end = session.end() => return end,
                made = make_pairing_proof(
                    hook,
                    self.computer.key,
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
                    return End::Silence;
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
    }

    async fn granted<C: Future<Output = Decision> + Send>(
        self,
        mut settlement: Option<ProofSettlement>,
        confirm: impl FnOnce(PairedComputer) -> C + Send,
    ) -> QrPairingResult {
        if self.already_paired {
            settle(settlement, PairingProofOutcome::Accepted).await;
            return QrPairingResult::Proved(self.computer);
        }
        if let Some(settlement) = &mut settlement {
            settlement.unconfirmed();
        }
        if confirm(self.computer.clone()).await != Decision::Confirm {
            settle(settlement, PairingProofOutcome::NotUsed).await;
            return QrPairingResult::NotConfirmed;
        }
        // After the person's yes, the app's key and the computer belong together.
        // A task of its own finishes both even if the caller stops waiting.
        let Self {
            computer, store, ..
        } = self;
        let key = computer.key;
        tokio::spawn(async move {
            // The key comes first, because a session may start as soon as the
            // computer is saved.
            settle(settlement, PairingProofOutcome::Accepted).await;
            save(store, computer).await
        })
        .await
        .unwrap_or_else(|error| {
            tracing::error!(target: "fed_client", peer_id = %key.fingerprint(), %error, "saving a paired computer failed");
            QrPairingResult::Failed(QrPairingFailure::Store)
        })
    }
}

async fn settle(settlement: Option<ProofSettlement>, outcome: PairingProofOutcome) {
    if let Some(settlement) = settlement {
        settlement.settle(outcome).await;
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
    tracing::error!(target: "fed_client", peer_id = %key.fingerprint(), %error, "the computer granted the pairing, but its key couldn't be saved");
    QrPairingResult::Failed(QrPairingFailure::Store)
}
