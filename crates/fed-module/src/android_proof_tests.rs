use std::{
    collections::VecDeque,
    sync::atomic::{AtomicUsize, Ordering},
};

use fed_core::pairing::SessionProof;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use super::*;
use crate::{
    android_attest::tests::fixture::{self, Case},
    runtime::qr_pairing_tests::Fixture,
};

/// A serial number in the middle of the test chains.
pub(crate) const SERIAL: &str = "5401";
/// Another phone's.
pub(crate) const OTHER_SERIAL: &str = "abcdef12";
const HANG_GUARD: Duration = Duration::from_secs(30);

/// Let `store` accept the chains that these tests make. Without it, only a
/// chain below Google's roots would pass.
pub(crate) fn trust_test_chains(store: &FedStore) {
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
pub(crate) fn chain_with(
    challenge: ProofChallenge,
    change: impl FnOnce(&mut Case),
) -> Vec<Vec<u8>> {
    let mut case = Case::factory();
    case.key().challenge = challenge.as_bytes().to_vec();
    change(&mut case);
    case.encode()
}

pub(crate) fn chain(challenge: ProofChallenge) -> Vec<Vec<u8>> {
    chain_with(challenge, |_| {})
}

pub(crate) fn unlocked(case: &mut Case) {
    fixture::put(&mut case.key().hardware, 704, fixture::root_of_trust(0, 2));
}

/// The seed of an approval key, which is another key than the release proof's.
pub(crate) const APPROVAL_SEED: u8 = 0x5a;
/// The first serial number of [`approval_chain`]. No other chain here has it.
pub(crate) const APPROVAL_SERIAL: &str = "a11";
/// The serial number of the second key itself in the chains below.
pub(crate) const TAP_SERIAL: &str = "7a09";

/// The certificates that `phone` sends with the approval key of `seed`, after
/// `change`. They aren't valid at the time of the test: the phone shows this
/// chain to computers that it meets months later.
pub(crate) fn approval_chain_with(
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
pub(crate) fn tap_chain_with(
    phone: PublicKey,
    seed: u8,
    change: impl FnOnce(&mut Case),
) -> Vec<Vec<u8>> {
    let mut case = Case::tap();
    case.key().challenge = ProofChallenge::tap_key(&phone).as_bytes().to_vec();
    case.chain[0].key = seed;
    case.chain[0].serial = vec![0x7a, 0x09];
    change(&mut case);
    case.encode()
}

/// The key's own serial number and one that the release proof has, too.
pub(crate) fn kept_certificates(own: &str) -> KeyCertificates {
    KeyCertificates {
        serials: vec![own.to_owned(), "388".to_owned()],
        security_level: android_attest::SecurityLevel::TrustedEnvironment,
    }
}

/// The signature that the key of [`chain`] makes for a session.
pub(crate) fn session_signature(handshake_hash: &[u8; 32]) -> SessionProof {
    SessionProof::AndroidKey {
        signature: fixture::sign(
            fixture::LEAF_SEED,
            ProofChallenge::session(handshake_hash).as_bytes(),
        ),
    }
}

/// What the check of [`chain`] gives when the list decided nothing yet.
pub(crate) fn passed(received_ms: u64) -> CheckedProof {
    CheckedProof {
        state: ProofState::Waiting,
        public_key: Some(fixture::leaf_public_key()),
        serials: ["1", SERIAL, "388", "ca11"].map(str::to_owned).to_vec(),
        received_ms,
    }
}

pub(crate) fn refused(refusal: Refusal, received_ms: u64) -> CheckedProof {
    CheckedProof {
        state: ProofState::Refused(refusal),
        public_key: None,
        serials: Vec::new(),
        received_ms,
    }
}

pub(crate) fn list_json(serials: &[&str]) -> Vec<u8> {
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
pub(crate) type ListAnswer = Option<Result<Vec<u8>, String>>;

/// A source that answers from a script, then repeats the last answer.
pub(crate) struct ScriptedList {
    answers: Mutex<VecDeque<ListAnswer>>,
    fetches: Mutex<Vec<Instant>>,
}

impl ScriptedList {
    pub(crate) fn new(answers: impl IntoIterator<Item = ListAnswer>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().collect()),
            fetches: Mutex::default(),
        })
    }

    pub(crate) fn fetches(&self) -> usize {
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

fn install(store: &FedStore, source: &Arc<ScriptedList>) {
    proofs(store).install_source(source.clone());
}

fn pair_phone(fixture: &Fixture) {
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
    };
    rdv_cli_begin_pairing_ceremony_for_machine(
        &fixture.path,
        fixture.phone,
        now_ms() + 60_000,
        None,
    )
    .unwrap();
    rdv_cli_confirm_pairing_ceremony_for_device(&fixture.path, fixture.phone, None, "phone")
        .unwrap();
}

fn state(fixture: &Fixture) -> Option<ProofState> {
    fixture
        .store
        .android_proof(fixture.phone)
        .unwrap()
        .map(|proof| proof.state)
}

const ALL_STATES: [ProofState; 9] = [
    ProofState::Accepted,
    ProofState::Waiting,
    ProofState::WaitedTooLong,
    ProofState::Withdrawn,
    ProofState::Refused(Refusal::Unlocked),
    ProofState::Refused(Refusal::NotHardware),
    ProofState::Refused(Refusal::Revoked),
    ProofState::Refused(Refusal::OtherApp),
    ProofState::Refused(Refusal::Invalid),
];

#[test]
fn every_state_keeps_its_words_through_the_store() {
    let mut words = std::collections::BTreeSet::new();
    for state in ALL_STATES {
        assert_eq!(ProofState::parse(state.name(), state.reason()), Some(state));
        assert!(words.insert((state.name(), state.reason())), "{state:?}");
        let proof = CheckedProof {
            state,
            ..passed(17)
        };
        let staged = serde_json::to_string(&proof).unwrap();
        assert_eq!(
            serde_json::from_str::<CheckedProof>(&staged).unwrap(),
            proof
        );
        // The prompt has 200 characters for everything.
        assert!(
            wording::prompt_suffix(state).chars().count() <= 60,
            "{state:?}"
        );
        assert_eq!(
            wording::sentence(&state.to_json()).is_none(),
            state == ProofState::Accepted
        );
    }
    assert_eq!(ProofState::parse("waiting", None), None);
    assert_eq!(ProofState::parse("accepted", Some("revoked")), None);
    assert_eq!(wording::sentence(&serde_json::json!(null)), None);
    assert_eq!(
        wording::sentence(&serde_json::json!({"state": "paused"})),
        None
    );
}

#[test]
fn the_list_and_the_time_decide_only_what_is_open() {
    let now = 100 * DAY_MS;
    let list = |age_ms: u64, serial| KeyList::parse(now - age_ms, &list_json(&[serial])).unwrap();
    let serials = passed(0).serials;
    let judge = |state: ProofState, age_ms: u64, list: Option<&KeyList>| {
        state.judge(&serials, now - age_ms, list, now)
    };
    use ProofState::{Accepted, WaitedTooLong, Waiting, Withdrawn};
    let revoked = ProofState::Refused(Refusal::Revoked);

    let (clean, listed) = (list(0, OTHER_SERIAL), list(0, SERIAL));
    assert_eq!(judge(Waiting, 0, None), Waiting);
    assert_eq!(judge(Waiting, 0, Some(&clean)), Accepted);
    assert_eq!(judge(Waiting, 0, Some(&listed)), revoked);
    assert_eq!(judge(Accepted, 0, None), Accepted);
    assert_eq!(judge(Accepted, 90 * DAY_MS, Some(&clean)), Accepted);
    assert_eq!(judge(Accepted, 0, Some(&listed)), Withdrawn);

    // Seven days, and not a moment longer or from the future.
    assert_eq!(
        judge(Waiting, 0, Some(&list(7 * DAY_MS, OTHER_SERIAL))),
        Accepted
    );
    assert_eq!(
        judge(Waiting, 0, Some(&list(7 * DAY_MS + 1, OTHER_SERIAL))),
        Waiting
    );
    let future = KeyList::parse(now + 1, &list_json(&[OTHER_SERIAL])).unwrap();
    assert_eq!(judge(Waiting, 0, Some(&future)), Waiting);
    assert_eq!(future.fresh_for(now), Duration::ZERO);

    assert_eq!(judge(Waiting, 30 * DAY_MS, None), Waiting);
    assert_eq!(judge(Waiting, 30 * DAY_MS + 1, None), WaitedTooLong);
    assert_eq!(judge(Waiting, 30 * DAY_MS + 1, Some(&clean)), WaitedTooLong);

    // An entry that disappears brings nothing back.
    for decided in ALL_STATES {
        if !matches!(decided, Accepted | Waiting) {
            for list in [None, Some(&clean), Some(&listed)] {
                assert_eq!(judge(decided, 90 * DAY_MS, list), decided);
            }
        }
    }

    // A staged proof wasn't accepted for a phone yet.
    let staged = CheckedProof {
        state: Accepted,
        ..passed(now)
    };
    assert_eq!(staged.judge(Some(&listed), now), revoked);
    assert_eq!(staged.judge(Some(&clean), now), Accepted);
    assert_eq!(staged.judge(None, now), Waiting);
}

async fn check_qr(fixture: &Fixture, change: impl FnOnce(&mut Case)) -> CheckedProof {
    let challenge = ProofChallenge::qr_pairing(&[0x11; 32]);
    check(
        &fixture.store,
        challenge,
        chain_with(challenge, change),
        "a test",
    )
    .await
}

/// One line for each age of the stored copy, with and without a working server.
#[tokio::test]
async fn an_arriving_proof_fetches_only_what_is_older_than_a_day() {
    let hour = DAY_MS / 24;
    // (age of the copy in ms, or none; the server works; requests; state)
    for (stored, works, requests, state) in [
        (None, true, 1, ProofState::Accepted),
        (None, false, 1, ProofState::Waiting),
        (Some(-(23 * hour as i64)), false, 0, ProofState::Accepted),
        (Some(-(25 * hour as i64)), true, 1, ProofState::Accepted),
        (Some(-(25 * hour as i64)), false, 1, ProofState::Accepted),
        (Some(-(8 * DAY_MS as i64)), false, 1, ProofState::Waiting),
        (Some(-(8 * DAY_MS as i64)), true, 1, ProofState::Accepted),
        (Some(hour as i64), false, 1, ProofState::Waiting),
        (Some(hour as i64), true, 1, ProofState::Accepted),
    ] {
        let fixture = Fixture::new();
        trust_test_chains(&fixture.store);
        if let Some(offset) = stored {
            let fetched = now_ms().checked_add_signed(offset).unwrap();
            fixture
                .store
                .android_put_list_for_test(fetched, &[OTHER_SERIAL]);
        }
        let source = ScriptedList::new([Some(if works {
            Ok(list_json(&[OTHER_SERIAL]))
        } else {
            Err("no network".into())
        })]);
        install(&fixture.store, &source);
        let proof = check_qr(&fixture, |_| {}).await;
        assert_eq!(
            (proof.state, source.fetches()),
            (state, requests),
            "stored {stored:?}, works {works}"
        );
        assert_eq!(proof.public_key, Some(fixture::leaf_public_key()));
        assert_eq!(proof.serials, passed(0).serials);
    }
}

#[tokio::test]
async fn a_listed_chain_is_refused_and_other_refusals_cause_no_request() {
    let fixture = Fixture::new();
    trust_test_chains(&fixture.store);
    let source = ScriptedList::new([Some(Ok(list_json(&[SERIAL])))]);
    install(&fixture.store, &source);
    type Change = fn(&mut Case);
    let refusals: [(Change, Refusal); 4] = [
        (unlocked, Refusal::Unlocked),
        (
            |case| case.key().keymint_level = fixture::SOFTWARE,
            Refusal::NotHardware,
        ),
        (
            |case| {
                fixture::put(
                    &mut case.key().software,
                    709,
                    fixture::application(&["io.example.other"], &[fixture::DIGEST]),
                );
            },
            Refusal::OtherApp,
        ),
        (|case| case.key().challenge = vec![0; 32], Refusal::Invalid),
    ];
    for (change, refusal) in refusals {
        let proof = check_qr(&fixture, change).await;
        assert_eq!(proof.state, ProofState::Refused(refusal));
        assert_eq!((proof.public_key, proof.serials), (None, vec![]));
    }
    assert_eq!(
        source.fetches(),
        0,
        "Google hears nothing of a refused phone"
    );
    let proof = check_qr(&fixture, |_| {}).await;
    assert_eq!(proof.state, ProofState::Refused(Refusal::Revoked));
    assert_eq!(source.fetches(), 1);
}

/// Without the installed source, which only the daemon has, nothing is fetched.
#[tokio::test]
async fn a_program_without_a_source_never_fetches() {
    let fixture = Fixture::new();
    trust_test_chains(&fixture.store);
    assert_eq!(check_qr(&fixture, |_| {}).await.state, ProofState::Waiting);
    assert!(proofs(&fixture.store).source.get().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_holds_the_check_for_five_seconds() {
    let fixture = Fixture::new();
    trust_test_chains(&fixture.store);
    let source = ScriptedList::new([None]);
    install(&fixture.store, &source);
    let started = Instant::now();
    assert_eq!(check_qr(&fixture, |_| {}).await.state, ProofState::Waiting);
    let waited = started.elapsed();
    assert!(
        (CHECK_WAIT..CHECK_WAIT + Duration::from_secs(1)).contains(&waited),
        "{waited:?}"
    );
}

#[derive(Clone)]
enum Answer {
    Http(String, Vec<u8>),
    Silence,
}

fn ok(body: Vec<u8>) -> Answer {
    Answer::Http("200 OK".into(), body)
}

/// A local server that gives each request the same answer. Returns its address,
/// the number of requests, and the last request.
async fn serve_list(answer: Answer) -> (String, Arc<AtomicUsize>, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/attestation/status",
        listener.local_addr().unwrap()
    );
    let (count, last) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::default()));
    let (counted, seen) = (Arc::clone(&count), Arc::clone(&last));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (answer, counted, seen) = (answer.clone(), counted.clone(), Arc::clone(&seen));
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(read) if read > 0 => request.extend_from_slice(&buffer[..read]),
                        _ => return,
                    }
                }
                *lock(&seen) = String::from_utf8(request).unwrap();
                counted.fetch_add(1, Ordering::SeqCst);
                let Answer::Http(status, body) = answer else {
                    return std::future::pending().await;
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });
        }
    });
    (url, count, last)
}

async fn fetch_over_http(answer: Answer, timeout: Duration) -> (Result<(), String>, usize, String) {
    let fixture = Fixture::new();
    let (url, count, last) = serve_list(answer).await;
    // The daemon does this at its start.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    proofs(&fixture.store).install_source(Arc::new(HttpKeyList::new(&url, timeout).unwrap()));
    tokio::time::timeout(HANG_GUARD, refresh(&fixture.store, false))
        .await
        .expect("the fetch ends");
    let stored = fixture.store.android_key_list().unwrap();
    let failed = lock(&proofs(&fixture.store).retry).is_some();
    assert_eq!(
        stored.is_none(),
        failed,
        "either a new copy or a later retry"
    );
    let last = lock(&last).clone();
    (
        stored.map(|_| ()).ok_or_else(|| "no copy".into()),
        count.load(Ordering::SeqCst),
        last,
    )
}

#[tokio::test]
async fn the_list_is_read_over_http_and_the_request_says_nothing() {
    let answer = ok(list_json(&[OTHER_SERIAL]));
    let (result, requests, request) = fetch_over_http(answer, HANG_GUARD).await;
    assert_eq!((result, requests), (Ok(()), 1));
    let mut lines: Vec<_> = request.trim_end().split("\r\n").collect();
    assert_eq!(lines.remove(0), "GET /attestation/status HTTP/1.1");
    lines.sort_unstable();
    assert_eq!(lines.len(), 2, "only what HTTP needs: {lines:?}");
    assert_eq!(lines[0], "accept: */*");
    assert!(lines[1].starts_with("host: 127.0.0.1:"), "{lines:?}");
}

#[tokio::test]
async fn unusable_answers_store_nothing() {
    let good = list_json(&[OTHER_SERIAL]);
    let (elsewhere, followed, _) = serve_list(ok(good.clone())).await;
    let mut padded = good.clone();
    padded.resize(MAX_STATUS_LIST_BYTES + 1, b' ');
    let mut largest = good.clone();
    largest.resize(MAX_STATUS_LIST_BYTES, b' ');
    let http = |status: &str, body: &[u8]| Answer::Http(status.into(), body.to_vec());
    for (name, answer) in [
        ("empty", ok(br#"{"entries":{}}"#.to_vec())),
        ("broken", ok(good[..good.len() - 1].to_vec())),
        ("no body", ok(Vec::new())),
        ("too large", ok(padded)),
        ("not found", http("404 Not Found", &good)),
        ("partial", http("206 Partial Content", &good)),
        (
            "redirect",
            http(&format!("302 Found\r\nLocation: {elsewhere}"), &good),
        ),
    ] {
        let (result, requests, _) = fetch_over_http(answer, HANG_GUARD).await;
        assert!(result.is_err(), "{name}");
        assert_eq!(requests, 1, "{name}");
    }
    assert_eq!(
        followed.load(Ordering::SeqCst),
        0,
        "no redirect is followed"
    );
    let silent = fetch_over_http(Answer::Silence, Duration::from_millis(200)).await;
    assert!(silent.0.is_err());
    let largest = fetch_over_http(ok(largest), HANG_GUARD).await;
    assert_eq!(largest.0, Ok(()));
}

/// A failed fetch keeps the old copy, which stays usable for its seven days.
#[tokio::test]
async fn a_failed_fetch_keeps_the_old_copy() {
    let fixture = Fixture::new();
    let fetched = now_ms() - 2 * DAY_MS;
    fixture
        .store
        .android_put_list_for_test(fetched, &[OTHER_SERIAL]);
    let before = fixture.store.android_key_list().unwrap();
    let source = ScriptedList::new([
        Some(Ok(br#"{"entries":{}}"#.to_vec())),
        Some(Err("no network".into())),
    ]);
    install(&fixture.store, &source);
    for request in 1..=2 {
        refresh(&fixture.store, false).await;
        assert_eq!(source.fetches(), request);
        assert_eq!(fixture.store.android_key_list().unwrap(), before);
    }
}

async fn fetched(source: &ScriptedList, count: usize) {
    tokio::time::timeout(Duration::from_secs(30 * 24 * 60 * 60), async {
        while source.fetches() < count {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("the next fetch comes");
}

#[tokio::test(start_paused = true)]
async fn computers_without_a_deciding_android_phone_never_fetch() {
    for proof in [
        None,
        Some(refused(Refusal::Unlocked, now_ms())),
        Some(refused(Refusal::Revoked, now_ms())),
    ] {
        let fixture = Fixture::new();
        pair_phone(&fixture);
        if let Some(proof) = &proof {
            fixture.store.android_record_for_test(fixture.phone, proof);
        }
        let source = ScriptedList::new([Some(Ok(list_json(&[OTHER_SERIAL])))]);
        install(&fixture.store, &source);
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(keep_list(fixture.store.clone(), shutdown.clone()));
        tokio::time::sleep(Duration::from_secs(3 * 24 * 60 * 60)).await;
        fixture.store.management_signals.pairing_changed();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(source.fetches(), 0, "{proof:?}");
        shutdown.cancel();
        task.await.unwrap();
    }
}

/// The pairing's signal wakes the task. Failures wait 1, 2, 4 … 60 minutes, and
/// the first good copy decides the waiting phone.
#[tokio::test(start_paused = true)]
async fn a_waiting_phone_is_decided_by_the_first_good_copy() {
    for (serial, decided) in [
        (OTHER_SERIAL, ProofState::Accepted),
        (SERIAL, ProofState::Refused(Refusal::Revoked)),
    ] {
        let fixture = Fixture::new();
        pair_phone(&fixture);
        let failures = 9;
        let mut answers = vec![Some(Err("no network".to_owned())); failures];
        answers.push(Some(Ok(list_json(&[serial]))));
        let source = ScriptedList::new(answers);
        install(&fixture.store, &source);
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(keep_list(fixture.store.clone(), shutdown.clone()));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(source.fetches(), 0);

        proofs(&fixture.store).closing_sessions(&fixture.store, fixture.phone, || {
            fixture
                .store
                .android_record_for_test(fixture.phone, &passed(now_ms()))
        });
        assert_eq!(state(&fixture), Some(ProofState::Waiting));
        fetched(&source, failures + 1).await;
        let minutes: Vec<_> = lock(&source.fetches)
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).as_secs() / 60)
            .collect();
        assert_eq!(minutes, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        tokio::time::timeout(HANG_GUARD, async {
            while state(&fixture) == Some(ProofState::Waiting) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state(&fixture), Some(decided));

        // A fresh copy is enough until a day has passed on the clock.
        tokio::time::sleep(Duration::from_secs(12 * 60 * 60)).await;
        assert_eq!(source.fetches(), failures + 1);
        shutdown.cancel();
        task.await.unwrap();
    }
}

#[tokio::test]
async fn an_accepted_phone_keeps_the_list_a_day_old_at_most() {
    let fixture = Fixture::new();
    pair_phone(&fixture);
    fixture
        .store
        .android_put_list_for_test(now_ms(), &[OTHER_SERIAL]);
    let accepted = fixture
        .store
        .android_record_for_test(fixture.phone, &passed(now_ms()));
    assert_eq!(accepted, ProofState::Accepted);
    fixture
        .store
        .android_put_list_for_test(now_ms() - DAY_MS - 1, &[OTHER_SERIAL]);
    let source = ScriptedList::new([Some(Ok(list_json(&[SERIAL])))]);
    install(&fixture.store, &source);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(keep_list(fixture.store.clone(), shutdown.clone()));
    tokio::time::timeout(HANG_GUARD, async {
        while state(&fixture) == Some(ProofState::Accepted) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the new copy withdraws the phone");
    assert_eq!(state(&fixture), Some(ProofState::Withdrawn));
    assert_eq!(source.fetches(), 1);

    // The entry disappears again: nothing comes back by itself.
    fixture
        .store
        .android_install_list(&list_json(&[OTHER_SERIAL]), now_ms())
        .unwrap();
    assert_eq!(state(&fixture), Some(ProofState::Withdrawn));
    shutdown.cancel();
    task.await.unwrap();
}

#[test]
fn a_phone_that_waited_thirty_days_is_refused() {
    let fixture = Fixture::new();
    pair_phone(&fixture);
    fixture
        .store
        .android_record_for_test(fixture.phone, &passed(now_ms() - 29 * DAY_MS));
    assert!(fixture
        .store
        .android_upkeep(now_ms())
        .unwrap()
        .changes
        .is_empty());
    let upkeep = fixture.store.android_upkeep(now_ms() + 2 * DAY_MS).unwrap();
    assert_eq!(
        upkeep.changes,
        [ProofChange {
            peer: fixture.phone,
            state: ProofState::WaitedTooLong
        }]
    );
    assert!(!upkeep.needed, "nothing depends on the list any more");
    assert_eq!(
        state(&fixture).unwrap().to_json(),
        serde_json::json!({"state": "refused", "reason": "list_too_old"})
    );
}
