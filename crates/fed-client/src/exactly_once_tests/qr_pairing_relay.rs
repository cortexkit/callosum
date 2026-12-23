//! Pairing by QR code over the account's relay, beside the direct addresses.
//! The addresses lead to streams in memory. The relay's pipe is a real socket,
//! so the paused clock is held while one is in use.

use super::*;
use crate::{
    exactly_once::{
        dial_ordinary::{accept_one_side, accept_pipe, ordered_keys, ticket_for},
        racing::{Net, Rig, Site},
    },
    qr_pairing::{pair_through, RELAY_ADDRESS},
};
use cortexkit_fed_client::control::{RelayControlError, RelayControlReceiver, RelayGrantTicket};
use fed_core::{
    identity::{Ed25519Public, ProviderError, Signature},
    rdv::PipeSide,
};
use tokio::time::advance;

/// Longer than any pairing here, on the paused clock.
const TOO_LONG: Duration = Duration::from_secs(300);

/// Keeps the paused clock still until this is dropped. Without it the clock
/// runs to the next time limit whenever a real socket makes everybody wait.
struct HeldClock {
    _release: std::sync::mpsc::Sender<()>,
}

fn hold_clock() -> HeldClock {
    let (release, held) = std::sync::mpsc::channel::<()>();
    // Tokio doesn't advance a paused clock while a blocking task runs. This one
    // gives up after a while, so that a hanging test reaches its time limit.
    tokio::task::spawn_blocking(move || {
        let _ = held.recv_timeout(GUARD);
    });
    HeldClock { _release: release }
}

/// Give everything that can go on without a passing clock the time to do so,
/// what waits for a local socket included.
async fn let_all_run() {
    for _ in 0..2_000 {
        tokio::task::yield_now().await;
    }
}

/// The next byte, or `None` once the phone has let go of this connection.
async fn next_byte(stream: &mut (impl AsyncRead + Unpin)) -> Option<u8> {
    let mut byte = [0];
    match stream.read(&mut byte).await {
        Ok(1) => Some(byte[0]),
        _ => None,
    }
}

async fn assert_nothing_comes(stream: &mut (impl AsyncRead + Unpin), why: &str) {
    tokio::select! {
        biased;
        byte = next_byte(stream) => panic!("{why}: {byte:?}"),
        () = let_all_run() => {}
    }
}

/// Where the answer to a request for a relay goes.
type Grant = oneshot::Sender<Result<RelayGrantTicket, RelayControlError>>;

struct Caller {
    phone: Phone,
    net: Arc<Net>,
    addresses: Vec<String>,
    computer: PublicKey,
}

impl Caller {
    async fn pair(&self) -> QrPairingResult {
        let request = self
            .phone
            .request(code(self.computer, SECRET), self.addresses.clone());
        pair_through(
            &*self.net,
            request,
            |step| self.phone.seen.lock().unwrap().push(step),
            |computer| self.phone.ask(computer),
        )
        .await
    }

    fn paired_at(&self, address: &str) -> QrPairingResult {
        QrPairingResult::Paired(PairedComputer {
            key: self.computer,
            name: "Studio Mac".into(),
            address: address.into(),
        })
    }
}

/// The computer, and the account's relay between it and the phone.
struct Far {
    key: Arc<DeviceKeypair>,
    /// Connections to the computer's direct addresses.
    direct: mpsc::UnboundedReceiver<DuplexStream>,
    requests: RelayControlReceiver,
    relay: TcpListener,
}

impl Far {
    async fn asked(&mut self) -> Grant {
        let request = self.requests.recv().await.expect("the phone wants a relay");
        assert_eq!(request.peer, self.key.public());
        request.response
    }

    fn ticket(&self) -> RelayGrantTicket {
        ticket_for(&self.relay, self.key.public(), PipeSide::A)
    }

    async fn direct(&mut self) -> DuplexStream {
        self.direct.recv().await.unwrap()
    }
}

/// A phone that may open the relay, and a computer with these addresses.
async fn scene(sites: &[(&str, Site)]) -> (Caller, Far) {
    let (lower, higher) = ordered_keys();
    scene_of(sites, lower, higher).await
}

async fn scene_of(
    sites: &[(&str, Site)],
    phone: DeviceKeypair,
    computer: DeviceKeypair,
) -> (Caller, Far) {
    let mut rig = Rig::new(sites);
    let requests = rig.with_relay();
    let (control, _) = rig.config.relay.take().unwrap();
    let phone = Arc::new(phone);
    let mut caller = Caller {
        phone: Phone::with_key(phone.clone(), computer.public()),
        net: rig.net,
        addresses: sites.iter().map(|(address, _)| (*address).into()).collect(),
        computer: computer.public(),
    };
    caller.phone.relay = Some((control, phone));
    let far = Far {
        key: Arc::new(computer),
        direct: rig.incoming,
        requests,
        relay: listen().await.0,
    };
    (caller, far)
}

async fn both<T>(
    pairing: impl std::future::Future<Output = QrPairingResult>,
    script: impl std::future::Future<Output = T>,
) -> (QrPairingResult, T) {
    timeout(TOO_LONG, async { tokio::join!(pairing, script) })
        .await
        .expect("the pairing or its script hangs")
}

fn refused(code: &str) -> RelayControlError {
    RelayControlError::Refused {
        code: code.into(),
        message: "a text from the service".into(),
        retry_after_ms: None,
    }
}

#[tokio::test(start_paused = true)]
async fn qr_relay_joins_after_one_second_or_when_no_address_is_left() {
    let dead = [("a", Site::Dead), ("b", Site::Dead), ("c", Site::Dead)];
    let unused = [("a", Site::Refused), ("b", Site::Refused)];
    for (sites, expected) in [
        (&dead[..], 1000..1050),
        (&[("a", Site::Silent)], 1000..1050),
        (&unused, 0..50),
        (&[], 0..50),
    ] {
        let (caller, mut far) = scene(sites).await;
        let start = Instant::now();
        let (_, took) = both(caller.pair(), async {
            let grant = far.asked().await;
            let took = start.elapsed().as_millis();
            assert!(grant.send(Err(RelayControlError::Unavailable)).is_ok());
            took
        })
        .await;
        assert!(expected.contains(&took), "{sites:?}: asked after {took} ms");
        assert_eq!(caller.net.opened.lock().unwrap().len(), sites.len());
    }
}

/// The sites make the relay fail before the addresses do, and after them.
#[tokio::test(start_paused = true)]
async fn qr_pairing_says_that_the_computer_is_offline_unless_something_answered() {
    use QrPairingResult::{ComputerOffline, NoAnswer, NoNetworkPath};
    for (site, code, expected) in [
        (Site::Dead, "target_offline", ComputerOffline),
        (Site::Refused, "target_offline", ComputerOffline),
        (Site::Silent, "target_offline", NoAnswer),
        (Site::Closes, "target_offline", NoAnswer),
        (Site::Dead, "rate_limited", NoNetworkPath),
        (Site::Refused, "rate_limited", NoNetworkPath),
    ] {
        // Two addresses, so that the dead ones outlast the relay's refusal.
        let (caller, mut far) = scene(&[("a", site), ("b", site)]).await;
        let (ended, ()) = both(caller.pair(), async {
            let grant = far.asked().await;
            assert!(grant.send(Err(refused(code))).is_ok());
        })
        .await;
        assert_eq!(ended, expected, "{site:?}, {code}");
    }
}

#[tokio::test(start_paused = true)]
async fn qr_relay_stays_closed_when_an_address_answers_in_time() {
    let (caller, mut far) = scene(&[("home", Site::Far)]).await;
    let (ended, ()) = both(caller.pair(), async {
        let mut stream = far.direct().await;
        let mut noise = answer(&mut stream, &far.key).await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        noise.send_all(&mut stream, &granted_frame()).await.unwrap();
    })
    .await;
    assert_eq!(ended, caller.paired_at("home"));
    assert!(far.requests.recv().now_or_never().is_none());
}

/// The computer uses the code up before it answers, so a second handshake
/// beside the first one could waste it.
#[tokio::test(start_paused = true)]
async fn qr_relay_pipe_waits_until_the_direct_handshake_has_ended() {
    for direct_answers in [true, false] {
        let (caller, mut far) = scene(&[("home", Site::Computer)]).await;
        let (ended, ()) = both(caller.pair(), async {
            let mut direct = far.direct().await;
            let grant = far.asked().await;
            let _clock = hold_clock();
            assert!(grant.send(Ok(far.ticket())).is_ok());
            let mut pipe = accept_pipe(&far.relay).await;
            assert_nothing_comes(&mut pipe, "a second handshake began").await;
            if direct_answers {
                let mut noise = answer(&mut direct, &far.key).await.unwrap();
                // Closed while the words are shown, and without a byte.
                assert_eq!(next_byte(&mut pipe).await, None);
                noise.send_all(&mut direct, &granted_frame()).await.unwrap();
            } else {
                drop(direct);
                let mut noise = answer(&mut pipe, &far.key).await.unwrap();
                noise.send_all(&mut pipe, &granted_frame()).await.unwrap();
                assert_eq!(next_byte(&mut pipe).await, None);
            }
        })
        .await;
        let address = if direct_answers {
            "home"
        } else {
            RELAY_ADDRESS
        };
        assert_eq!(ended, caller.paired_at(address));
    }
}

#[tokio::test(start_paused = true)]
async fn qr_direct_connection_waits_until_the_relays_handshake_has_ended() {
    for relay_answers in [true, false] {
        let (caller, mut far) = scene(&[("dead", Site::Dead), ("home", Site::Computer)]).await;
        let (ended, ()) = both(caller.pair(), async {
            let grant = far.asked().await;
            let _clock = hold_clock();
            assert!(grant.send(Ok(far.ticket())).is_ok());
            let mut pipe = accept_pipe(&far.relay).await;
            let msg1 = read_handshake_record::<96>(&mut pipe).await.unwrap();
            // The dead address gives up after 2 s, and the next one connects.
            advance(Duration::from_millis(1100)).await;
            let mut direct = far.direct().await;
            assert_nothing_comes(&mut direct, "a second handshake began").await;
            if relay_answers {
                let mut noise = answer_to(&msg1, &mut pipe, &far.key).await.unwrap();
                assert_eq!(next_byte(&mut direct).await, None);
                noise.send_all(&mut pipe, &granted_frame()).await.unwrap();
                assert_eq!(next_byte(&mut pipe).await, None);
            } else {
                drop(pipe);
                let mut noise = answer(&mut direct, &far.key).await.unwrap();
                noise.send_all(&mut direct, &granted_frame()).await.unwrap();
            }
        })
        .await;
        let address = if relay_answers { RELAY_ADDRESS } else { "home" };
        assert_eq!(ended, caller.paired_at(address));
    }
}

#[tokio::test(start_paused = true)]
async fn qr_relay_works_after_something_else_answered_at_an_address() {
    for site in [Site::Silent, Site::Foreign, Site::Closes] {
        let (caller, mut far) = scene(&[("elsewhere", site)]).await;
        let (ended, ()) = both(caller.pair(), async {
            let grant = far.asked().await;
            let _clock = hold_clock();
            assert!(grant.send(Ok(far.ticket())).is_ok());
            let mut pipe = accept_pipe(&far.relay).await;
            let_all_run().await;
            if site == Site::Silent {
                // The direct handshake keeps its full 10 s. One has passed.
                advance(Duration::from_millis(9100)).await;
            }
            let mut noise = answer(&mut pipe, &far.key).await.unwrap();
            noise.send_all(&mut pipe, &granted_frame()).await.unwrap();
            assert_eq!(next_byte(&mut pipe).await, None);
        })
        .await;
        assert_eq!(ended, caller.paired_at(RELAY_ADDRESS), "{site:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn qr_pairing_with_the_higher_key_asks_for_no_relay() {
    let (lower, higher) = ordered_keys();
    let (caller, mut far) = scene_of(&[("a", Site::Dead)], higher, lower).await;
    let ended = timeout(TOO_LONG, caller.pair()).await.unwrap();
    assert_eq!(ended, QrPairingResult::NoNetworkPath);
    assert!(far.requests.recv().now_or_never().is_none());
}

#[tokio::test(start_paused = true)]
async fn qr_relay_carries_the_whole_ceremony_with_the_proof_before_the_words() {
    let (mut caller, mut far) = scene(&[("a", Site::Refused)]).await;
    let hook = Hook::new(
        &caller.phone.store,
        Reply::After(Duration::from_secs(5), android()),
    );
    caller.phone.hook = Some(hook.clone());
    let seen = &caller.phone.seen;
    let (ended, words) = both(caller.pair(), async {
        let grant = far.asked().await;
        let clock = hold_clock();
        assert!(grant.send(Ok(far.ticket())).is_ok());
        let mut pipe = accept_pipe(&far.relay).await;
        let mut noise = answer(&mut pipe, &far.key).await.unwrap();
        let_all_run().await;
        advance(Duration::from_secs(4)).await;
        let_all_run().await;
        assert_eq!(seen.lock().unwrap()[1..], [QrPairingProgress::MakingProof]);
        advance(Duration::from_secs(1)).await;
        expect_frame(&mut pipe, &mut noise, &android().frame().unwrap()).await;
        let_all_run().await;
        noise.send_all(&mut pipe, &granted_frame()).await.unwrap();
        assert_eq!(next_byte(&mut pipe).await, None, "closed before it asks");
        // The app takes a moment for its key.
        drop(clock);
        confirmation_words(&noise.handshake_hash())
    })
    .await;
    assert_eq!(ended, caller.paired_at(RELAY_ADDRESS));
    assert_eq!(
        *seen.lock().unwrap(),
        [
            QrPairingProgress::Connecting {
                computer_name: "Studio Mac".into()
            },
            QrPairingProgress::MakingProof,
            QrPairingProgress::Words(words),
        ]
    );
    assert_eq!(caller.phone.questions.lock().unwrap().len(), 1);
    assert_eq!(caller.phone.pins(), HashSet::from([caller.computer]));
    assert_eq!(
        *hook.settled.lock().unwrap(),
        [(caller.computer, PairingProofOutcome::Accepted, 0)]
    );
}

/// How far a pairing over the relay gets before its connection ends.
#[derive(Clone, Copy, Debug, PartialEq)]
enum CutOff {
    BeforeTheComputerCame,
    BeforeItAnswered,
    WhileTheWordsAreShown,
}

#[tokio::test(start_paused = true)]
async fn qr_relay_that_ends_early_tells_no_path_from_no_answer() {
    for (cut, expected) in [
        (
            CutOff::BeforeTheComputerCame,
            QrPairingResult::NoNetworkPath,
        ),
        (CutOff::BeforeItAnswered, QrPairingResult::NoAnswer),
        (CutOff::WhileTheWordsAreShown, QrPairingResult::NoAnswer),
    ] {
        let (caller, mut far) = scene(&[]).await;
        let (ended, ()) = both(caller.pair(), async {
            let grant = far.asked().await;
            let _clock = hold_clock();
            assert!(grant.send(Ok(far.ticket())).is_ok());
            if cut == CutOff::BeforeTheComputerCame {
                let mut one_side = accept_one_side(&far.relay).await;
                let_all_run().await;
                advance(Duration::from_millis(14_900)).await;
                let_all_run().await;
                assert!(one_side.next().now_or_never().is_none(), "gave up early");
                advance(Duration::from_millis(200)).await;
                assert!(!matches!(one_side.next().await, Some(Ok(_))));
                return;
            }
            let mut pipe = accept_pipe(&far.relay).await;
            if cut == CutOff::WhileTheWordsAreShown {
                let _noise = answer(&mut pipe, &far.key).await.unwrap();
                let_all_run().await;
            } else {
                read_handshake_record::<96>(&mut pipe).await.unwrap();
            }
        })
        .await;
        assert_eq!(ended, expected, "{cut:?}");
        let shown = cut == CutOff::WhileTheWordsAreShown;
        assert_eq!(caller.phone.words().is_some(), shown, "{cut:?}");
        assert!(caller.phone.pins().is_empty());
    }
}

struct BrokenSigner(DeviceKeypair);

impl CloudSigner for BrokenSigner {
    fn public_key(&self) -> Result<Ed25519Public, ProviderError> {
        CloudSigner::public_key(&self.0)
    }

    fn sign(&self, _: &[u8]) -> Result<Signature, ProviderError> {
        Err(ProviderError::SigningFailed)
    }
}

/// Only the relay needs the signing key.
#[tokio::test(start_paused = true)]
async fn qr_relay_without_a_usable_signing_key_leaves_the_addresses_alone() {
    for computer_answers in [true, false] {
        let (mut caller, mut far) = scene(&[("home", Site::Computer)]).await;
        let (_, signer) = caller.phone.relay.as_mut().unwrap();
        *signer = Arc::new(BrokenSigner((*caller.phone.key).clone()));
        let (ended, ()) = both(caller.pair(), async {
            let mut direct = far.direct().await;
            let grant = far.asked().await;
            let _clock = hold_clock();
            assert!(grant.send(Ok(far.ticket())).is_ok());
            // The phone hangs up instead of answering the relay's challenge.
            let hung_up = std::panic::AssertUnwindSafe(accept_one_side(&far.relay)).catch_unwind();
            assert!(hung_up.await.is_err());
            if computer_answers {
                let mut noise = answer(&mut direct, &far.key).await.unwrap();
                noise.send_all(&mut direct, &granted_frame()).await.unwrap();
            }
        })
        .await;
        let expected = if computer_answers {
            caller.paired_at("home")
        } else {
            QrPairingResult::Failed(QrPairingFailure::Identity(ProviderError::SigningFailed))
        };
        assert_eq!(ended, expected);
    }
}

/// What the pairing waits for when the app drops it.
#[derive(Clone, Copy, Debug)]
enum Dropped {
    AwaitingTheGrant,
    OpeningThePipe,
    ShowingTheWords,
}

#[tokio::test(start_paused = true)]
async fn qr_pairing_that_is_dropped_leaves_no_connection_and_no_task() {
    for at in [
        Dropped::AwaitingTheGrant,
        Dropped::OpeningThePipe,
        Dropped::ShowingTheWords,
    ] {
        let (caller, mut far) = scene(&[("home", Site::Computer)]).await;
        let mut pairing = Box::pin(caller.pair());
        let mut clock = None;
        let reach_the_moment = async {
            let mut open: Vec<Box<dyn AsyncRead + Unpin>> = Vec::new();
            let direct = far.direct().await;
            let grant = far.asked().await;
            clock = Some(hold_clock());
            let mut asked = None;
            match at {
                Dropped::AwaitingTheGrant => {
                    asked = Some(grant);
                    open.push(Box::new(direct));
                }
                Dropped::OpeningThePipe => {
                    assert!(grant.send(Ok(far.ticket())).is_ok());
                    let one_side = accept_one_side(&far.relay).await;
                    open.push(Box::new(fed_core::transport::WsCarrier::new(one_side)));
                    open.push(Box::new(direct));
                }
                Dropped::ShowingTheWords => {
                    drop(direct);
                    assert!(grant.send(Ok(far.ticket())).is_ok());
                    let mut pipe = accept_pipe(&far.relay).await;
                    answer(&mut pipe, &far.key).await.unwrap();
                    open.push(Box::new(pipe));
                }
            }
            let_all_run().await;
            (open, asked)
        };
        let reach_the_moment = async { timeout(TOO_LONG, reach_the_moment).await.unwrap() };
        let (open, asked) = tokio::select! {
            biased;
            reached = reach_the_moment => reached,
            ended = &mut pairing => panic!("{at:?}: ended with {ended:?}"),
        };
        let shown = matches!(at, Dropped::ShowingTheWords);
        assert_eq!(caller.phone.words().is_some(), shown, "{at:?}");
        assert!(!asked.as_ref().is_some_and(|asked| asked.is_closed()));
        drop(pairing);

        assert!(asked.is_none_or(|asked| asked.is_closed()), "{at:?}");
        for mut stream in open {
            let closed = async { while next_byte(&mut stream).await.is_some() {} };
            timeout(TOO_LONG, closed)
                .await
                .unwrap_or_else(|_| panic!("{at:?}: a connection stayed open"));
        }
        let tasks = Handle::current().metrics().num_alive_tasks();
        assert_eq!(tasks, 0, "{at:?}: a task goes on");
        assert!(caller.phone.pins().is_empty());
        drop(clock);
    }
}
