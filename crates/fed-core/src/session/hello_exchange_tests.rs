use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use serde_json::{json, Value};
use tokio::io::{duplex, DuplexStream, ReadBuf};

use super::*;
use crate::{
    frame::{FedFrame, HelloAnnouncement, LetsYouAdd},
    identity::DeviceKeypair,
    session::{
        encode_hello, encode_leaf_bridge_hello, encode_share_hello, exchange_hello,
        exchange_hello_announcing, exchange_leaf_bridge_hello, exchange_leaf_hello,
        exchange_share_hello, send_bye_bounded, send_hello_refusal_bye, NegotiatedSession,
        OutboundFrame, SessionDriver, SessionEvent, HELLO_DEADLINE, SUPPORTED_FEATURES,
    },
    transport::FixedHandshake,
};

const HANG_GUARD: Duration = Duration::from_secs(30);

fn params(name: &str) -> HelloParams {
    HelloParams {
        max_body_bytes: 16_777_216,
        max_in_flight: 64,
        max_subscriptions: 16,
        keepalive_interval_ms: 15_000,
        incarnation: "6f0a6e2e-33c1-4d9a-8a55-0b1f7f1c0a01".into(),
        ledger_epoch: format!("ledger-{name}"),
        device_name: name.into(),
        features: SUPPORTED_FEATURES
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect(),
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
    }
}

fn switched_off(name: &str) -> HelloParams {
    HelloParams {
        quantum_safe_link: false,
        ..params(name)
    }
}

/// What an attacker who broke X25519 has: every key of the Noise session, but
/// nothing of what the hellos carry. The same handshake gives it again.
struct Session {
    dialer: NoiseSession,
    acceptor: NoiseSession,
    seen_by_dialer: NoiseSession,
    seen_by_acceptor: NoiseSession,
}

fn session() -> Session {
    let (d, a) = (
        DeviceKeypair::generate().unwrap(),
        DeviceKeypair::generate().unwrap(),
    );
    let run = || FixedHandshake::run(&d, &[0x31; 32], &a, &[0x42; 32]);
    let (first, again) = (run(), run());
    Session {
        dialer: first.dialer,
        acceptor: first.acceptor,
        seen_by_dialer: again.dialer,
        seen_by_acceptor: again.acceptor,
    }
}

/// A stream that also keeps what was written into it.
struct Recorded {
    inner: DuplexStream,
    written: Arc<Mutex<Vec<u8>>>,
}

fn recorded(inner: DuplexStream) -> (Recorded, Arc<Mutex<Vec<u8>>>) {
    let written = Arc::new(Mutex::new(Vec::new()));
    (
        Recorded {
            inner,
            written: Arc::clone(&written),
        },
        written,
    )
}

impl AsyncRead for Recorded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Recorded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(count)) = result {
            self.written
                .lock()
                .unwrap()
                .extend_from_slice(&bytes[..count]);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The complete outer records in a recording.
fn split_records(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    while let Some((prefix, rest)) = bytes.split_first_chunk::<4>() {
        let (record, rest) = rest.split_at(u32::from_le_bytes(*prefix) as usize);
        records.push(record.to_vec());
        bytes = rest;
    }
    records
}

fn frames(plaintext: &[u8]) -> Vec<FedFrame> {
    FrameAssembler::new(1 << 20).feed(plaintext).unwrap()
}

/// The hello exchange of the versions before the second key exchange, as
/// `8c79e2413` does it, for either side: it sends its hello at once, reads the
/// other one meanwhile and knows nothing of `link_kem`. `behind` goes out in
/// the same Noise message as the hello.
async fn old_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    header: &[u8],
    behind: &[u8],
) -> Result<HelloHeader, HelloError> {
    let mut plaintext = encode_frame(header, &[]).unwrap();
    plaintext.extend_from_slice(behind);
    let mut record = Vec::new();
    noise.encrypt_outer_record_into(&plaintext, &mut record)?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let send = async {
        write_preframed_outer_record(&mut writer, &record)
            .await
            .map_err(HelloError::Transport)
    };
    let receive = async {
        let mut assembler = FrameAssembler::hello_only(false);
        loop {
            let ciphertext = read_outer_record(&mut reader).await?;
            let plaintext = noise.decrypt_message(&ciphertext)?;
            let (_, frame) =
                assembler
                    .feed_hello(&plaintext)
                    .map_err(|error| HelloError::Unreadable {
                        what: error.to_string(),
                    })?;
            if let Some(FedHeader::Hello(theirs)) = frame.map(|frame| frame.header) {
                return Ok(theirs);
            }
        }
    };
    Ok(tokio::try_join!(send, receive)?.1)
}

fn hello_header(name: &str) -> Vec<u8> {
    encode_hello(&params(name), &HelloAnnouncement::default())
}

/// `hello` with `link_kem` set to `value`.
fn with_member(hello: &[u8], value: &Value) -> Vec<u8> {
    let mut hello: Value = serde_json::from_slice(hello).unwrap();
    hello["link_kem"] = value.clone();
    serde_json::to_vec(&hello).unwrap()
}

async fn send_header(stream: &mut DuplexStream, noise: &mut NoiseSession, header: &[u8]) {
    noise
        .send_all(stream, &encode_frame(header, &[]).unwrap())
        .await
        .unwrap();
}

async fn next_frames(stream: &mut DuplexStream, noise: &mut NoiseSession) -> Vec<FedFrame> {
    let mut plaintext = Vec::new();
    noise.recv_chunk(stream, &mut plaintext).await.unwrap();
    frames(&plaintext)
}

/// Both directions carry a message, so both sides use the same keys.
async fn assert_keys_agree(
    (d, nd): (&mut DuplexStream, &mut NoiseSession),
    (a, na): (&mut DuplexStream, &mut NoiseSession),
) {
    let mut got = Vec::new();
    nd.send_all(d, b"from the dialer").await.unwrap();
    na.recv_chunk(a, &mut got).await.unwrap();
    na.send_all(a, b"from the acceptor").await.unwrap();
    nd.recv_chunk(d, &mut got).await.unwrap();
    assert_eq!(got, b"from the dialerfrom the acceptor");
}

async fn nothing_more_was_sent(stream: &mut DuplexStream) {
    let mut byte = [0; 1];
    let read = tokio::io::AsyncReadExt::read(stream, &mut byte);
    assert!(
        !matches!(
            tokio::time::timeout(Duration::from_millis(50), read).await,
            Ok(Ok(1..))
        ),
        "nothing may follow"
    );
}

#[tokio::test(start_paused = true)]
async fn both_sides_use_the_exchange_exactly_when_both_can() {
    for (dialer, acceptor, expected) in [
        (params("d"), params("a"), true),
        (switched_off("d"), params("a"), false),
        (params("d"), switched_off("a"), false),
        (switched_off("d"), switched_off("a"), false),
    ] {
        // Far smaller than either hello, so nobody can lean on a buffer.
        let (mut d, mut a) = duplex(16);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        let (at_dialer, at_acceptor) = tokio::join!(
            exchange_hello(&mut d, &mut nd, &dialer),
            exchange_hello(&mut a, &mut na, &acceptor),
        );
        let (at_dialer, at_acceptor) = (at_dialer.unwrap(), at_acceptor.unwrap());
        assert_eq!(at_dialer.quantum_safe, expected);
        assert_eq!(at_acceptor.quantum_safe, expected);
        assert_eq!(at_dialer.peer_ledger_epoch, "ledger-a");
        assert_eq!(at_acceptor.peer_ledger_epoch, "ledger-d");
        let send = async {
            nd.send_all(&mut d, b"from the dialer").await.unwrap();
            let mut got = Vec::new();
            nd.recv_chunk(&mut d, &mut got).await.unwrap();
            got
        };
        let answer = async {
            let mut got = Vec::new();
            na.recv_chunk(&mut a, &mut got).await.unwrap();
            na.send_all(&mut a, &got).await.unwrap();
        };
        assert_eq!(tokio::join!(send, answer).0, b"from the dialer");
    }
}

#[tokio::test(start_paused = true)]
async fn an_older_version_connects_from_either_side() {
    // Both sides of the old version send at once, so a stream that holds less
    // than one hello shows whether the new side reads while it writes.
    for capacity in [16, 1 << 16] {
        let (mut d, mut a) = duplex(capacity);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        let header = hello_header("old-d");
        let ours = params("a");
        let (old, new) = tokio::join!(
            old_exchange(&mut d, &mut nd, &header, &[]),
            exchange_hello(&mut a, &mut na, &ours),
        );
        assert_eq!(old.unwrap().ledger_epoch, "ledger-a");
        assert!(!new.unwrap().quantum_safe);

        let (mut d, mut a) = duplex(capacity);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        let header = hello_header("old-a");
        let ours = params("d");
        let (new, old) = tokio::join!(
            exchange_hello(&mut d, &mut nd, &ours),
            old_exchange(&mut a, &mut na, &header, &[]),
        );
        assert_eq!(old.unwrap().ledger_epoch, "ledger-d");
        assert!(!new.unwrap().quantum_safe);
    }
}

#[tokio::test(start_paused = true)]
async fn every_kind_of_session_runs_the_exchange() {
    async fn run<F>(dial: F, features: &[&str]) -> (NegotiatedSession, NegotiatedSession)
    where
        F: AsyncFnOnce(&mut DuplexStream, &mut NoiseSession) -> NegotiatedSession,
    {
        let (mut d, mut a) = duplex(1 << 16);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        let mut ours = params("a");
        ours.features
            .extend(features.iter().map(|feature| (*feature).to_owned()));
        let announce = HelloAnnouncement {
            lets_you_add: Some(LetsYouAdd {
                phone: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let (at_dialer, at_acceptor) = tokio::join!(
            dial(&mut d, &mut nd),
            exchange_hello_announcing(&mut a, &mut na, &ours, &announce),
        );
        assert_keys_agree((&mut d, &mut nd), (&mut a, &mut na)).await;
        (at_dialer, at_acceptor.unwrap())
    }
    let bridge = "4f1c2b7a9e3d5f60718293a4b5c6d7e8";
    let sessions = [
        run(
            async |s, n| exchange_hello(s, n, &params("d")).await.unwrap(),
            &[],
        )
        .await,
        run(
            async |s, n| exchange_leaf_hello(s, n, &params("d")).await.unwrap(),
            &[],
        )
        .await,
        run(
            async |s, n| {
                exchange_share_hello(s, n, &params("d"), &HelloAnnouncement::default())
                    .await
                    .unwrap()
            },
            &[FEATURE_SHARE_V1],
        )
        .await,
        run(
            async |s, n| {
                exchange_leaf_bridge_hello(s, n, &params("d"), None)
                    .await
                    .unwrap()
            },
            &[],
        )
        .await,
        run(
            async |s, n| {
                exchange_leaf_bridge_hello(s, n, &params("d"), Some(bridge))
                    .await
                    .unwrap()
            },
            &[],
        )
        .await,
    ];
    for (index, (at_dialer, at_acceptor)) in sessions.into_iter().enumerate() {
        assert!(at_dialer.quantum_safe && at_acceptor.quantum_safe);
        let advertised = at_dialer.peer_announcement.lets_you_add;
        assert_eq!(
            advertised.map(LetsYouAdd::classes),
            (index < 2).then_some(vec!["phone"])
        );
        assert_eq!(at_acceptor.peer_announcement.lets_you_add, None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_share_dialer_sends_nothing_to_a_computer_that_serves_no_shares() {
    let (mut d, mut a) = duplex(1 << 16);
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        ..
    } = session();
    send_header(&mut a, &mut na, &hello_header("a")).await;
    let error = exchange_share_hello(&mut d, &mut nd, &params("d"), &HelloAnnouncement::default())
        .await
        .unwrap_err();
    assert!(matches!(error, HelloError::ShareUnsupported), "{error:?}");
    assert!(!send_hello_refusal_bye(&mut d, &mut nd, &error)
        .await
        .unwrap());
    nothing_more_was_sent(&mut a).await;
}

#[tokio::test(start_paused = true)]
async fn the_dialer_sends_nothing_before_it_has_read_the_whole_hello() {
    let (mut d, mut a) = duplex(1 << 16);
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        ..
    } = session();
    let ours = params("d");
    let dial = tokio::spawn(async move {
        let result = exchange_hello(&mut d, &mut nd, &ours).await;
        (d, nd, result)
    });
    // The slow side's hello in three Noise messages, the last one late.
    let offer = link_kem::Offer::generate().unwrap();
    let frame = hello_frame(&hello_header("a"), Some(&offer.member())).unwrap();
    let cuts = [&frame[..2], &frame[2..900], &frame[900..]];
    for cut in &cuts[..2] {
        na.send_all(&mut a, cut).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        nothing_more_was_sent(&mut a).await;
    }
    na.send_all(&mut a, cuts[2]).await.unwrap();
    let (mut d, mut nd, result) = dial.await.unwrap();
    assert!(result.unwrap().quantum_safe);

    let got = next_frames(&mut a, &mut na).await;
    let [FedFrame {
        header: FedHeader::Hello(theirs),
        ..
    }] = got.as_slice()
    else {
        panic!("the dialer's first frame is its hello: {got:?}");
    };
    let answer = theirs.link_kem.clone().expect("an answer to the offer");
    let keys = offer.accept(&answer, &na.handshake_hash()).unwrap();
    na.use_link_keys(&keys);
    assert_keys_agree((&mut d, &mut nd), (&mut a, &mut na)).await;
}

#[tokio::test(start_paused = true)]
async fn an_answer_in_several_noise_messages_is_accepted() {
    let (mut d, mut a) = duplex(1 << 16);
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        ..
    } = session();
    let ours = params("a");
    let accept = tokio::spawn(async move {
        let result = exchange_hello(&mut a, &mut na, &ours).await;
        (a, na, result)
    });
    let theirs = received_hello(&mut d, &mut nd).await;
    let answer = link_kem::answer(&theirs.link_kem.clone().unwrap(), &nd.handshake_hash()).unwrap();
    let frame = hello_frame(&hello_header("d"), Some(&answer.member)).unwrap();
    for cut in frame.chunks(700) {
        nd.send_all(&mut d, cut).await.unwrap();
    }
    nd.use_link_keys(&answer.keys);
    let (mut a, mut na, result) = accept.await.unwrap();
    assert!(result.unwrap().quantum_safe);
    assert_keys_agree((&mut d, &mut nd), (&mut a, &mut na)).await;
}

async fn received_hello(stream: &mut DuplexStream, noise: &mut NoiseSession) -> HelloHeader {
    let mut got = next_frames(stream, noise).await;
    match got.remove(0).header {
        FedHeader::Hello(theirs) if got.is_empty() => theirs,
        other => panic!("expected exactly a hello, got {other:?} and {got:?}"),
    }
}

/// Members that no offer or answer may have, for the member name and length
/// of one role.
fn malformed_members(good: &Value, name: &str, other: &str) -> Vec<(String, Value)> {
    let mut cases = vec![
        ("null".to_owned(), json!(null)),
        ("a string".to_owned(), json!("ek")),
        ("an array".to_owned(), json!([good])),
        ("empty".to_owned(), json!({})),
    ];
    let mut change = |label: &str, member: &str, value: Option<Value>| {
        let mut changed = good.clone();
        match value {
            Some(value) => changed[member] = value,
            None => {
                changed.as_object_mut().unwrap().remove(member);
            }
        }
        cases.push((format!("{member}: {label}"), changed));
    };
    for member in [name, "r"] {
        let text = good[member].as_str().unwrap().to_owned();
        let last = text.chars().last().unwrap();
        // Both lengths leave unused bits in the last character. Setting one
        // of them gives other text for the same bytes.
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let next = alphabet
            .chars()
            .nth(alphabet.find(last).unwrap() + 1)
            .unwrap();
        change("missing", member, None);
        change("null", member, Some(json!(null)));
        change("a number", member, Some(json!(1)));
        change("empty", member, Some(json!("")));
        change("one character less", member, Some(json!(text[1..])));
        change("one group more", member, Some(json!(format!("AAAA{text}"))));
        change("padded", member, Some(json!(format!("{text}="))));
        change(
            "a character outside the alphabet",
            member,
            Some(json!(format!("+{}", &text[1..]))),
        );
        change(
            "not canonical",
            member,
            Some(json!(format!("{}{next}", &text[..text.len() - 1]))),
        );
    }
    change("the other role's", other, Some(good[name].clone()));
    cases
}

fn member_value(member: &str) -> Value {
    serde_json::from_str(member).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_malformed_offer_is_answered_with_a_bye_instead_of_a_hello() {
    let good = member_value(&link_kem::Offer::generate().unwrap().member());
    let mut cases = malformed_members(&good, "ek", "ct");
    // The right length, but no key: its first coefficient is not reduced.
    // Only encapsulating finds that.
    let mut unreduced = good.clone();
    unreduced["ek"] = json!(format!("____{}", &good["ek"].as_str().unwrap()[4..]));
    cases.push(("ek: not a key".into(), unreduced));
    for (case, member) in cases {
        let (mut d, mut a) = duplex(1 << 16);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        send_header(&mut a, &mut na, &with_member(&hello_header("a"), &member)).await;
        let error = exchange_hello(&mut d, &mut nd, &params("d"))
            .await
            .expect_err(&case);
        assert_eq!(error.bye_code(), Some("fed_limits_unsupported"), "{case}");
        assert_quotes_nothing(&error, &member);
        assert!(send_hello_refusal_bye(&mut d, &mut nd, &error)
            .await
            .unwrap());
        let got = next_frames(&mut a, &mut na).await;
        assert!(
            matches!(got.as_slice(), [FedFrame { header: FedHeader::Bye { code, .. }, .. }]
                if code == "fed_limits_unsupported"),
            "{case}: {got:?}"
        );
    }
}

/// Neither the text nor the `Debug` form of an error shows what a `link_kem`
/// carried.
fn assert_quotes_nothing(error: &HelloError, member: &Value) {
    let shown = format!("{error} {error:?}");
    for secret in member
        .as_object()
        .into_iter()
        .flat_map(|members| members.values())
        .filter_map(Value::as_str)
        .filter(|text| text.len() > 8)
    {
        assert!(!shown.contains(&secret[..8]), "{shown}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_hello_is_answered_with_a_bye_instead_of_a_hello() {
    let bridge_ready = crate::bridge::bridge_ready_header();
    for header in [
        &br#"{"type":"hello","versions":[1]}"#[..],
        br#"{"type":"hello","type":"hello"}"#,
        br#"{"type":"bye","code":"fed_shutdown"}"#,
        &bridge_ready,
    ] {
        let (mut d, mut a) = duplex(1 << 16);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        send_header(&mut a, &mut na, header).await;
        let error = exchange_hello(&mut d, &mut nd, &params("d"))
            .await
            .unwrap_err();
        assert_eq!(error.bye_code(), Some("fed_protocol_violation"));
        assert!(send_hello_refusal_bye(&mut d, &mut nd, &error)
            .await
            .unwrap());
        let got = next_frames(&mut a, &mut na).await;
        assert!(
            matches!(got.as_slice(), [FedFrame { header: FedHeader::Bye { code, .. }, .. }]
                if code == "fed_protocol_violation"),
            "{got:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn the_acceptor_reads_a_bye_in_place_of_the_hello_and_closes_silently() {
    let (mut d, mut a) = duplex(1 << 16);
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        ..
    } = session();
    send_bye_bounded(&mut d, &mut nd, "fed_internal\u{202e}", "no random numbers")
        .await
        .unwrap();
    let error = exchange_hello(&mut a, &mut na, &params("a"))
        .await
        .unwrap_err();
    assert!(matches!(&error, HelloError::PeerBye { code } if code == "fed_internal\u{202e}"));
    assert_eq!(
        error.to_string(),
        "the peer sent bye fed_internal instead of its hello"
    );
    assert!(!send_hello_refusal_bye(&mut a, &mut na, &error)
        .await
        .unwrap());
    let offered = received_hello(&mut d, &mut nd).await;
    assert!(offered.link_kem.is_some());
    nothing_more_was_sent(&mut d).await;
}

/// Run the accepting side against a dialer that sends the header `answer`
/// makes of its offer. Returns the error, the dialer's end and the header.
async fn refused_answer(
    ours: HelloParams,
    answer: impl FnOnce(&HelloHeader, &[u8; 32]) -> Vec<u8>,
) -> (HelloError, DuplexStream, NoiseSession) {
    let (mut d, mut a) = duplex(1 << 16);
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        ..
    } = session();
    let accept = tokio::spawn(async move {
        let error = exchange_hello(&mut a, &mut na, &ours).await.unwrap_err();
        let sent = send_hello_refusal_bye(&mut a, &mut na, &error)
            .await
            .unwrap();
        assert_eq!(sent, error.bye_code().is_some());
        error
    });
    let theirs = received_hello(&mut d, &mut nd).await;
    let header = answer(&theirs, &nd.handshake_hash());
    send_header(&mut d, &mut nd, &header).await;
    (accept.await.unwrap(), d, nd)
}

#[tokio::test(start_paused = true)]
async fn a_malformed_answer_ends_the_connection_without_a_bye() {
    let offer = link_kem::Offer::generate().unwrap();
    let offered = with_member(&hello_header("a"), &member_value(&offer.member()));
    let Ok(FedHeader::Hello(offered)) = crate::frame::parse_header(&offered) else {
        panic!("a hello with an offer parses");
    };
    let answer = link_kem::answer(&offered.link_kem.unwrap(), &[7; 32]).unwrap();
    for (case, member) in malformed_members(&member_value(&answer.member), "ct", "ek") {
        let (error, mut d, _) =
            refused_answer(params("a"), |_, _| with_member(&hello_header("d"), &member)).await;
        assert!(
            matches!(&error, HelloError::Unreadable { .. }),
            "{case}: {error:?}"
        );
        assert_quotes_nothing(&error, &member);
        nothing_more_was_sent(&mut d).await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_first_frame_of_the_dialer_gets_no_bye() {
    for header in [
        &br#"{"type":"hello","versions":[1]}"#[..],
        br#"{"type":"keepalive"}"#,
        br#"{"type":"bye"}"#,
    ] {
        for ours in [params("a"), switched_off("a")] {
            let (error, mut d, _) = refused_answer(ours, |_, _| header.to_vec()).await;
            assert!(matches!(&error, HelloError::Unreadable { .. }), "{error:?}");
            nothing_more_was_sent(&mut d).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_without_an_offer_ends_the_connection_without_a_bye() {
    let offer = member_value(&link_kem::Offer::generate().unwrap().member());
    let (error, mut d, _) = refused_answer(switched_off("a"), |theirs, _| {
        assert_eq!(theirs.link_kem, None, "switched off means no offer");
        with_member(&hello_header("d"), &offer)
    })
    .await;
    assert!(
        matches!(&error, HelloError::Unreadable { what } if what.contains("offer")),
        "{error:?}"
    );
    nothing_more_was_sent(&mut d).await;
}

/// The hello of a dialer that answers properly but announces something the
/// acceptor refuses, and the keys that dialer then uses.
#[tokio::test(start_paused = true)]
async fn the_acceptor_refuses_a_hello_under_the_new_key() {
    for (member, value, code) in [
        ("versions", json!([99]), "fed_version_unsupported"),
        ("max_in_flight", json!(0), "fed_limits_unsupported"),
        ("session_kind", json!("lease"), "fed_limits_unsupported"),
    ] {
        let mut keys = None;
        let (error, mut d, mut nd) = refused_answer(params("a"), |theirs, h| {
            let answer = link_kem::answer(&theirs.link_kem.clone().unwrap(), h).unwrap();
            let mut hello: Value = serde_json::from_slice(&with_member(
                &hello_header("d"),
                &member_value(&answer.member),
            ))
            .unwrap();
            hello[member] = value;
            keys = Some(answer.keys);
            serde_json::to_vec(&hello).unwrap()
        })
        .await;
        assert_eq!(error.bye_code(), Some(code));
        nd.use_link_keys(&keys.unwrap());
        let got = next_frames(&mut d, &mut nd).await;
        assert!(
            matches!(got.as_slice(), [FedFrame { header: FedHeader::Bye { code: got, .. }, .. }]
                if got == code),
            "{got:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn the_dialer_refuses_a_hello_after_its_own_and_under_the_new_key() {
    for (member, value, code) in [
        ("versions", json!([99]), "fed_version_unsupported"),
        ("max_in_flight", json!(0), "fed_limits_unsupported"),
        ("session_kind", json!("share"), "fed_protocol_violation"),
    ] {
        let (mut d, mut a) = duplex(1 << 16);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        let offer = link_kem::Offer::generate().unwrap();
        let mut hello: Value = serde_json::from_slice(&with_member(
            &hello_header("a"),
            &member_value(&offer.member()),
        ))
        .unwrap();
        hello[member] = value;
        send_header(&mut a, &mut na, &serde_json::to_vec(&hello).unwrap()).await;
        let error = exchange_hello(&mut d, &mut nd, &params("d"))
            .await
            .unwrap_err();
        assert_eq!(error.bye_code(), Some(code));
        assert!(send_hello_refusal_bye(&mut d, &mut nd, &error)
            .await
            .unwrap());

        let answer = received_hello(&mut a, &mut na).await.link_kem.unwrap();
        na.use_link_keys(&offer.accept(&answer, &na.handshake_hash()).unwrap());
        let got = next_frames(&mut a, &mut na).await;
        assert!(
            matches!(got.as_slice(), [FedFrame { header: FedHeader::Bye { code: got, .. }, .. }]
                if got == code),
            "{got:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn bytes_behind_a_hello_with_the_member_are_a_violation_under_the_new_key() {
    let extra = [
        encode_frame(br#"{"type":"keepalive"}"#, &[]).unwrap(),
        vec![9],
    ];
    for extra in extra {
        // Behind the acceptor's hello.
        let (mut d, mut a) = duplex(1 << 16);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        let offer = link_kem::Offer::generate().unwrap();
        let mut plaintext = hello_frame(&hello_header("a"), Some(&offer.member()))
            .unwrap()
            .to_vec();
        plaintext.extend_from_slice(&extra);
        na.send_all(&mut a, &plaintext).await.unwrap();
        let error = exchange_hello(&mut d, &mut nd, &params("d"))
            .await
            .unwrap_err();
        assert_eq!(error.bye_code(), Some("fed_protocol_violation"));
        send_hello_refusal_bye(&mut d, &mut nd, &error)
            .await
            .unwrap();
        let answer = received_hello(&mut a, &mut na).await.link_kem.unwrap();
        na.use_link_keys(&offer.accept(&answer, &na.handshake_hash()).unwrap());
        assert_violation_bye(&next_frames(&mut a, &mut na).await);

        // Behind the dialer's hello.
        let (mut d, mut a) = duplex(1 << 16);
        let Session {
            dialer: mut nd,
            acceptor: mut na,
            ..
        } = session();
        let accept = tokio::spawn(async move {
            let error = exchange_hello(&mut a, &mut na, &params("a"))
                .await
                .unwrap_err();
            send_hello_refusal_bye(&mut a, &mut na, &error)
                .await
                .unwrap();
            error
        });
        let theirs = received_hello(&mut d, &mut nd).await;
        let answer = link_kem::answer(&theirs.link_kem.unwrap(), &nd.handshake_hash()).unwrap();
        let mut plaintext = hello_frame(&hello_header("d"), Some(&answer.member))
            .unwrap()
            .to_vec();
        plaintext.extend_from_slice(&extra);
        nd.send_all(&mut d, &plaintext).await.unwrap();
        nd.use_link_keys(&answer.keys);
        assert_eq!(
            accept.await.unwrap().bye_code(),
            Some("fed_protocol_violation")
        );
        assert_violation_bye(&next_frames(&mut d, &mut nd).await);
    }
}

fn assert_violation_bye(got: &[FedFrame]) {
    assert!(
        matches!(got, [FedFrame { header: FedHeader::Bye { code, .. }, .. }]
            if code == "fed_protocol_violation"),
        "{got:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_older_dialer_may_have_frames_behind_its_hello_although_we_offered() {
    let (mut d, mut a) = duplex(1 << 16);
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        ..
    } = session();
    let behind = encode_frame(br#"{"type":"keepalive"}"#, &[]).unwrap();
    let header = hello_header("old-d");
    let ours = params("a");
    let (old, new) = tokio::join!(
        old_exchange(&mut d, &mut nd, &header, &behind),
        exchange_hello(&mut a, &mut na, &ours),
    );
    assert!(old.unwrap().link_kem.is_some(), "we offered");
    assert!(!new.unwrap().quantum_safe);
    assert_eq!(na.unread_plaintext, behind);
}

#[tokio::test(start_paused = true)]
async fn a_wrong_ciphertext_shows_at_the_next_message() {
    let (mut d, mut a) = duplex(1 << 16);
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        ..
    } = session();
    let accept = tokio::spawn(async move {
        let result = exchange_hello(&mut a, &mut na, &params("a")).await;
        (a, na, result)
    });
    let theirs = received_hello(&mut d, &mut nd).await;
    let answer = link_kem::answer(&theirs.link_kem.unwrap(), &nd.handshake_hash()).unwrap();
    let mut member = member_value(&answer.member);
    let ct = member["ct"].as_str().unwrap().to_owned();
    let first = if ct.starts_with('A') { "B" } else { "A" };
    member["ct"] = json!(format!("{first}{}", &ct[1..]));
    send_header(&mut d, &mut nd, &with_member(&hello_header("d"), &member)).await;
    nd.use_link_keys(&answer.keys);
    let (mut a, mut na, result) = accept.await.unwrap();
    assert!(result.unwrap().quantum_safe, "ML-KEM doesn't notice");
    nd.send_all(&mut d, b"a call").await.unwrap();
    let error = na.recv_chunk(&mut a, &mut Vec::new()).await.unwrap_err();
    assert!(matches!(error, TransportError::Noise(_)), "{error}");
}

#[tokio::test(start_paused = true)]
async fn silence_and_a_half_written_hello_end_at_the_deadline_without_a_bye() {
    for half in [false, true] {
        for dialing in [false, true] {
            let (mut near, mut far) = duplex(1 << 16);
            let Session {
                dialer, acceptor, ..
            } = session();
            let (mut ours, mut theirs) = if dialing {
                (dialer, acceptor)
            } else {
                (acceptor, dialer)
            };
            if half {
                let frame = encode_frame(&hello_header("half"), &[]).unwrap();
                theirs.send_all(&mut far, &frame[..40]).await.unwrap();
            }
            let started = Instant::now();
            let error = exchange_hello(&mut near, &mut ours, &params("near"))
                .await
                .unwrap_err();
            assert!(matches!(error, HelloError::Timeout), "{error:?}");
            assert_eq!(started.elapsed(), HELLO_DEADLINE);
            assert!(!send_hello_refusal_bye(&mut near, &mut ours, &error)
                .await
                .unwrap());
        }
    }
}

/// A recording keeps both hellos readable to somebody who breaks X25519 one
/// day, and nothing behind them.
#[tokio::test(start_paused = true)]
async fn the_noise_keys_open_the_hellos_and_nothing_behind_them() {
    let (d, a) = duplex(1 << 16);
    let ((mut d, from_dialer), (mut a, from_acceptor)) = (recorded(d), recorded(a));
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        mut seen_by_dialer,
        mut seen_by_acceptor,
    } = session();
    let (dialer, acceptor) = (params("d"), params("a"));
    let (at_dialer, at_acceptor) = tokio::join!(
        exchange_hello(&mut d, &mut nd, &dialer),
        exchange_hello(&mut a, &mut na, &acceptor),
    );
    assert!(at_dialer.unwrap().quantum_safe && at_acceptor.unwrap().quantum_safe);
    nd.send_all(&mut d, b"a question").await.unwrap();
    na.send_all(&mut a, b"an answer").await.unwrap();

    for (recording, eyes) in [
        (&from_dialer, &mut seen_by_acceptor),
        (&from_acceptor, &mut seen_by_dialer),
    ] {
        let records = split_records(&recording.lock().unwrap());
        assert_eq!(records.len(), 2, "a hello and one message");
        let hello = eyes.decrypt_message(&records[0]).unwrap();
        assert!(matches!(
            frames(&hello).as_slice(),
            [FedFrame {
                header: FedHeader::Hello(_),
                ..
            }]
        ));
        assert!(eyes.decrypt_message(&records[1]).is_err());
    }
}

/// The driver reads ahead, and the dialer's first call leaves right behind
/// its hello. The acceptor must not have opened that call with the old key.
#[tokio::test(start_paused = true)]
async fn a_call_right_behind_the_hello_reaches_a_driver_that_reads_ahead() {
    let (d, a) = duplex(1 << 20);
    let Session {
        dialer: mut nd,
        acceptor: mut na,
        ..
    } = session();
    let (mut d, mut a) = (d, a);
    let (dialer, acceptor) = (params("d"), params("a"));
    let dial = async {
        exchange_hello(&mut d, &mut nd, &dialer).await.unwrap();
        for id in 0..3 {
            let header = format!(r#"{{"type":"unknown_{id}"}}"#);
            nd.send_all(&mut d, &encode_frame(header.as_bytes(), &[]).unwrap())
                .await
                .unwrap();
        }
        nd.send_all(
            &mut d,
            &encode_frame(
                br#"{"type":"effect_status","query_id":1,"effect":{"incarnation":"6f0a6e2e-33c1-4d9a-8a55-0b1f7f1c0a01","seq":7}}"#,
                &[],
            )
            .unwrap(),
        )
        .await
        .unwrap();
    };
    let accept = async { exchange_hello(&mut a, &mut na, &acceptor).await.unwrap() };
    let ((), negotiated) = tokio::join!(dial, accept);
    assert!(negotiated.quantum_safe);
    let (driver, handle, mut events) = SessionDriver::new(a, na, negotiated, acceptor.clone());
    let running = tokio::spawn(driver.run());
    let mut seen = false;
    while !seen {
        let event = tokio::time::timeout(HANG_GUARD, events.recv())
            .await
            .expect("the first call arrives")
            .expect("the session is open");
        match event {
            SessionEvent::Frame(frame) => {
                seen = matches!(frame.header, FedHeader::EffectStatus { .. });
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
    handle
        .send(OutboundFrame {
            header_json: br#"{"type":"keepalive"}"#.to_vec(),
            body: Vec::new(),
        })
        .await
        .unwrap();
    let got = next_frames(&mut d, &mut nd).await;
    assert!(
        matches!(got[0].header, FedHeader::Keepalive { .. }),
        "{got:?}"
    );
    handle.fence();
    running.await.unwrap();
}

#[test]
fn a_received_member_never_shows_in_debug_output() {
    let member = link_kem::Offer::generate().unwrap().member();
    let header = with_member(&hello_header("a"), &member_value(&member));
    let parsed = crate::frame::parse_header(&header).unwrap();
    let shown = format!("{parsed:?}");
    assert!(shown.contains("HelloLinkKem(..)"), "{shown}");
    let secret = member_value(&member)["r"].as_str().unwrap().to_owned();
    assert!(!shown.contains(&secret), "{shown}");
}

/// Over real TCP: the time from the first connect to a finished hello on both
/// sides, with and without the exchange, and a refusal that has to get through
/// although the other side has already sent more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_over_real_tcp() {
    use crate::transport::{initiate, respond};
    use tokio::net::{TcpListener, TcpStream};

    const ROUNDS: usize = 200;
    let (d, a) = (
        Arc::new(DeviceKeypair::generate().unwrap()),
        Arc::new(DeviceKeypair::generate().unwrap()),
    );
    let mut medians = Vec::new();
    for quantum_safe in [false, true] {
        let mut times = Vec::new();
        for _ in 0..ROUNDS {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (ours, pinned, local) = (
                HelloParams {
                    quantum_safe_link: quantum_safe,
                    ..params("a")
                },
                [d.public()],
                Arc::clone(&a),
            );
            let accept = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.set_nodelay(true).unwrap();
                let mut noise = respond(&mut stream, local, &pinned).await.unwrap();
                exchange_hello(&mut stream, &mut noise, &ours)
                    .await
                    .unwrap()
            });
            let started = std::time::Instant::now();
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut noise = initiate(&mut stream, d.clone(), a.public()).await.unwrap();
            let negotiated = exchange_hello(&mut stream, &mut noise, &params("d"))
                .await
                .unwrap();
            assert_eq!(negotiated.quantum_safe, quantum_safe);
            assert_eq!(accept.await.unwrap().quantum_safe, quantum_safe);
            times.push(started.elapsed());
        }
        times.sort();
        medians.push((times[ROUNDS / 2], times[ROUNDS * 95 / 100]));
    }
    println!(
        "connect, handshake and hellos over local TCP, median / 95th percentile of {ROUNDS}: \
         without the exchange {:?} / {:?}, with it {:?} / {:?}",
        medians[0].0, medians[0].1, medians[1].0, medians[1].1
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (pinned, local) = ([d.public()], Arc::clone(&a));
    let refuse = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut noise = respond(&mut stream, local, &pinned).await.unwrap();
        exchange_hello(&mut stream, &mut noise, &params("a"))
            .await
            .unwrap();
        // The second-session refusal: the hellos were fine.
        send_bye_bounded(&mut stream, &mut noise, "fed_duplicate_session", "")
            .await
            .unwrap();
        // Read what the dialer sent meanwhile, so that closing doesn't reset
        // the connection under the bye.
        noise
            .recv_chunk(&mut stream, &mut Vec::new())
            .await
            .unwrap();
    });
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut noise = initiate(&mut stream, d, a.public()).await.unwrap();
    exchange_hello(&mut stream, &mut noise, &params("d"))
        .await
        .unwrap();
    noise.send_all(&mut stream, b"already sent").await.unwrap();
    let mut plaintext = Vec::new();
    noise.recv_chunk(&mut stream, &mut plaintext).await.unwrap();
    assert!(matches!(
        frames(&plaintext).as_slice(),
        [FedFrame { header: FedHeader::Bye { code, .. }, .. }] if code == "fed_duplicate_session"
    ));
    refuse.await.unwrap();
}

/// The share and bridge headers are the ones production dials with, so their
/// members stay beside `link_kem` in one JSON object.
#[test]
fn the_member_joins_a_hello_of_every_kind() {
    let member = link_kem::Offer::generate().unwrap().member();
    for hello in [
        hello_header("d"),
        encode_share_hello(&params("d"), &HelloAnnouncement::default()),
        encode_leaf_bridge_hello(&params("d"), None),
    ] {
        let frame = hello_frame(&hello, Some(&member)).unwrap();
        let mut expected: Value = serde_json::from_slice(&hello).unwrap();
        expected["link_kem"] = member_value(&member);
        let header_len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(
            serde_json::from_slice::<Value>(&frame[4..4 + header_len]).unwrap(),
            expected
        );
        assert_eq!(frames(&frame).len(), 1);
    }
}
