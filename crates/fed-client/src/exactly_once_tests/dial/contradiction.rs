//! Links to a computer whose record of changes contradicts this device's: it
//! lost a change that it had confirmed. Everything runs on in-memory streams
//! and a paused clock. A watermark that reaches the computer where a frame is
//! expected fails the test, because it is an event of its own.

use super::{
    dial_ordinary::seed_leaf_recovery,
    racing::{modern_hello, Rig, Site},
    *,
};
use cortexkit_fed_client::{LinkStatus, ReconnectingSession};

const CATALOG: &[u8] = br#"{"modules":[{"module_id":"remote","management":{"operations":[
    {"name":"get","kind":"query"},
    {"name":"follow","kind":"query","delivery":"watch"},
    {"name":"put","kind":"mutate"}
]}}]}"#;

type Link = ReconnectingSession<MemoryStore>;
type Change = JoinHandle<Result<(Terminal, MutationVerdict), OriginCallError>>;

async fn expect_status_query(peer: &mut LeafPeer, expected: &EffectRef) {
    let header = peer.next_frame().await.header;
    assert!(
        matches!(&header, FedHeader::EffectStatus { effect } if effect == expected),
        "{header:?}"
    );
}

/// Say for certain that the computer never had this change in this record.
async fn never_had(peer: &LeafPeer, effect: &EffectRef, epoch: &str) {
    let header_json = effect_status_result_header(
        &effect.incarnation,
        effect.seq,
        epoch,
        EffectStatusKind::NotFound,
        None,
        false,
        true,
    );
    let answer = OutboundFrame {
        header_json,
        body: Vec::new(),
    };
    peer.handle.send(answer).await.unwrap();
}

async fn answer(peer: &LeafPeer, effect: &EffectRef, kind: &str, body: &[u8]) {
    let header_json = call_frame_header(&effect.incarnation, effect.seq, kind, false, true, false);
    let answer = OutboundFrame {
        header_json,
        body: body.to_vec(),
    };
    peer.handle.send(answer).await.unwrap();
}

async fn session(link: &Link) -> OriginSession {
    timeout(GUARD, link.session()).await.unwrap().unwrap()
}

/// Start a change and wait until the computer has it.
async fn start_change(
    client: &Arc<Client>,
    session: &OriginSession,
    peer: &mut LeafPeer,
) -> (EffectRef, Change) {
    let (client, session) = (Arc::clone(client), session.clone());
    let change = tokio::spawn(async move {
        let request = OriginRequest::Unary {
            surface: CallSurface::Management,
            body: br#"{"method":"put","params":{}}"#.to_vec(),
        };
        client
            .call_mutating_with_verdict(&session, "remote", request, in_turn(), ORIGIN_DEADLINE_MS)
            .await
    });
    let header = peer.next_frame().await.header;
    let FedHeader::Call {
        effect,
        mutating: Some(true),
        ..
    } = header
    else {
        panic!("expected the change on the wire, got {header:?}");
    };
    (effect, change)
}

async fn change_works(client: &Arc<Client>, session: &OriginSession, peer: &mut LeafPeer) {
    let (effect, change) = start_change(client, session, peer).await;
    answer(peer, &effect, "response", b"{}").await;
    let (_, verdict) = change.await.unwrap().unwrap();
    assert_eq!(verdict, MutationVerdict::Ran);
    assert!(matches!(
        row_state(client, effect).await,
        SendLogState::Recorded { .. }
    ));
}

/// The list of operations, a read, a watch and a change all work on the link's
/// session.
async fn everything_works(client: &Arc<Client>, link: &Link, peer: &mut LeafPeer) {
    let session = session(link).await;
    assert_eq!(link.status(), LinkStatus::Connected);
    peer.send(
        serde_json::json!({"type": "catalog", "generation": 1}),
        CATALOG,
    )
    .await;
    let catalog = timeout(GUARD, session.wait_for_catalog_change(None)).await;
    let operations = &catalog.unwrap().unwrap().modules[0].operations;
    let names: Vec<_> = operations.iter().map(|op| op.name.as_str()).collect();
    assert_eq!(names, ["follow", "get", "put"]);

    let read = tokio::spawn({
        let (client, session) = (Arc::clone(client), session.clone());
        async move {
            let body = br#"{"method":"get","params":{}}"#.to_vec();
            client
                .call_unary(
                    &session,
                    "remote",
                    CallSurface::Management,
                    body,
                    ORIGIN_DEADLINE_MS,
                )
                .await
        }
    });
    let FedHeader::Call { effect, .. } = peer.next_frame().await.header else {
        panic!("expected the read on the wire");
    };
    answer(peer, &effect, "response", b"[1]").await;
    assert_eq!(read.await.unwrap().unwrap().body, b"[1]");

    let mut watch = session
        .open_watch("remote", "follow", b"{}".to_vec())
        .await
        .unwrap();
    let FedHeader::Subscribe { id, .. } = peer.next_frame().await.header else {
        panic!("expected a subscribe");
    };
    peer.send(serde_json::json!({"type": "open", "id": id}), &[])
        .await;
    peer.send(serde_json::json!({"type": "notice", "id": id}), b"news")
        .await;
    let notice = timeout(GUARD, watch.next()).await.unwrap();
    assert_eq!(notice.unwrap().unwrap(), b"news");
    drop(watch);
    assert_eq!(
        peer.next_frame().await.header,
        FedHeader::Unsubscribe { id }
    );

    change_works(client, &session, peer).await;
}

/// The mark stays, and neither the store nor the wire has a watermark for it.
async fn still_marked_without_a_watermark(rig: &Rig, peer: &mut LeafPeer) {
    let computer = PeerEpoch {
        fingerprint: rig.computer.public().fingerprint(),
        incarnation: PEER_INCARNATION.into(),
        ledger_epoch: EPOCH.into(),
    };
    let marked = (computer.fingerprint.clone(), EPOCH.to_owned());
    assert!(rig.store.state.lock().unwrap().poisoned.contains(&marked));
    assert_eq!(
        rig.client.confirmed_watermark(computer).await.unwrap(),
        None
    );
    let keepalive = Duration::from_millis(fed_core::profile::MAX_KEEPALIVE_MS);
    tokio::time::sleep(keepalive * 2).await;
    // The computer's driver reports only a keepalive that has a watermark.
    let event = peer.events.try_recv();
    assert!(
        matches!(event, Err(mpsc::error::TryRecvError::Empty)),
        "{event:?}"
    );
}

/// A change that both sides had recorded before the computer lost it.
async fn recorded_change(rig: &Rig) -> EffectRef {
    let effect = seed_leaf_recovery(&rig.client, rig.computer.public()).await;
    rig.store
        .settle_recorded(&effect, CallFrameKind::Response, b"{}", false)
        .unwrap();
    effect
}

fn mark_epoch(rig: &Rig) {
    let computer = rig.computer.public().fingerprint();
    rig.store.poison_epoch(&computer, EPOCH, "test").unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_epoch_that_is_already_marked_gets_a_full_session() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    recorded_change(&rig).await;
    mark_epoch(&rig);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let mut peer = rig.accept().await;
    // The first frame must be the read: nothing is left to ask about.
    everything_works(&rig.client, &link, &mut peer).await;
    still_marked_without_a_watermark(&rig, &mut peer).await;
}

/// The contradiction shows while the session is being set up, and an earlier
/// change is still open then.
#[tokio::test(start_paused = true)]
async fn a_contradiction_found_during_recovery_leaves_a_full_session() {
    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let recorded = recorded_change(&rig).await;
    let open = seed_leaf_recovery(&rig.client, rig.computer.public()).await;
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let mut peer = rig.accept().await;
    expect_status_query(&mut peer, &recorded).await;
    never_had(&peer, &recorded, EPOCH).await;
    expect_status_query(&mut peer, &open).await;
    assert_eq!(link.status(), LinkStatus::Connecting);
    never_had(&peer, &open, EPOCH).await;

    everything_works(&rig.client, &link, &mut peer).await;
    assert!(matches!(
        row_state(&rig.client, open).await,
        SendLogState::Ambiguous
    ));
    still_marked_without_a_watermark(&rig, &mut peer).await;
}

/// How a change at a marked epoch loses its answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Loss {
    /// The connection breaks.
    Connection,
    /// The connection breaks, and the computer comes back with a new record.
    ConnectionAndRecord,
    /// The computer says that it doesn't know the outcome.
    Interrupted,
    /// The app gives up waiting.
    Cancelled,
}

#[tokio::test(start_paused = true)]
async fn a_change_without_its_answer_stays_unknown_at_a_marked_epoch() {
    for loss in [
        Loss::Connection,
        Loss::ConnectionAndRecord,
        Loss::Interrupted,
        Loss::Cancelled,
    ] {
        let mut rig = Rig::new(&[("home", Site::Computer)]);
        mark_epoch(&rig);
        let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
        let mut peer = rig.accept().await;
        let first = session(&link).await;
        first.apply_catalog(1, CATALOG).unwrap();
        let (effect, change) = start_change(&rig.client, &first, &mut peer).await;
        let epoch = match loss {
            Loss::ConnectionAndRecord => "new-record",
            _ => EPOCH,
        };
        match loss {
            Loss::Connection | Loss::ConnectionAndRecord => {
                peer.handle.fence();
                let mut hello = modern_hello();
                hello.ledger_epoch = epoch.into();
                peer = rig.accept_with(hello).await.0;
            }
            Loss::Interrupted => {
                let error = br#"{"code":"fed_dispatch_ambiguous","message":"lost"}"#;
                answer(&peer, &effect, "error", error).await;
            }
            Loss::Cancelled => {
                change.abort();
                let header = peer.next_frame().await.header;
                assert!(
                    matches!(&header, FedHeader::CallCancel { effect: cancelled } if *cancelled == effect),
                    "{header:?}"
                );
                let error = br#"{"code":"fed_cancelled","message":"cancelled"}"#;
                answer(&peer, &effect, "error", error).await;
            }
        }
        expect_status_query(&mut peer, &effect).await;
        never_had(&peer, &effect, epoch).await;

        let result = change.await;
        if loss == Loss::Cancelled {
            assert!(result.unwrap_err().is_cancelled());
        } else {
            let error = result.unwrap().unwrap_err();
            assert_eq!(error.verdict(), MutationVerdict::Unknown, "{loss:?}");
            assert!(
                matches!(&error, OriginCallError::OutcomeUnknown { effect: named, .. } if *named == effect),
                "{loss:?}: {error:?}"
            );
        }

        // The next change goes out only once this one is settled, and it is
        // the next frame: the lost one is never sent again.
        let next = session(&link).await;
        next.apply_catalog(2, CATALOG).unwrap();
        if loss == Loss::ConnectionAndRecord {
            // A new record is trusted again, so its watermark may go out.
            continue_with_a_watermark(&rig, &effect, &mut peer).await;
        } else {
            change_works(&rig.client, &next, &mut peer).await;
            still_marked_without_a_watermark(&rig, &mut peer).await;
        }
        let state = row_state(&rig.client, effect).await;
        assert!(matches!(state, SendLogState::Ambiguous), "{loss:?}");
    }
}

async fn continue_with_a_watermark(rig: &Rig, settled: &EffectRef, peer: &mut LeafPeer) {
    let event = timeout(GUARD, peer.events.recv()).await.unwrap().unwrap();
    assert!(
        matches!(&event, SessionEvent::Keepalive { confirmed_watermark: Some(watermark), .. } if watermark == settled),
        "{event:?}"
    );
    let marked = (rig.computer.public().fingerprint(), EPOCH.to_owned());
    assert!(rig.store.state.lock().unwrap().poisoned.contains(&marked));
}

/// Keeps the fields of every error line that this thread writes.
#[derive(Clone, Default)]
struct ErrorLines(Arc<Mutex<Vec<BTreeMap<&'static str, String>>>>);

struct Fields(BTreeMap<&'static str, String>);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name(), format!("{value:?}"));
    }
}

impl tracing::Subscriber for ErrorLines {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::ERROR
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Fields(BTreeMap::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test(start_paused = true)]
async fn the_log_names_a_contradiction_once_and_nothing_of_the_change() {
    let lines = ErrorLines::default();
    let _logging = tracing::subscriber::set_default(lines.clone());
    // With only one subscriber in the process, tracing keeps the answer of the
    // first thread that reaches a log line for all threads. Another test
    // without a subscriber could switch the line off. A second one prevents it.
    let _second = tracing::Dispatch::new(lines.clone());

    let mut rig = Rig::new(&[("home", Site::Computer)]);
    let recorded = recorded_change(&rig).await;
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let mut peer = rig.accept().await;
    expect_status_query(&mut peer, &recorded).await;
    never_had(&peer, &recorded, EPOCH).await;
    session(&link).await;
    for _ in 0..2 {
        peer.handle.fence();
        peer = rig.accept().await;
        session(&link).await;
    }

    let lines = lines.0.lock().unwrap();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let fields: Vec<_> = lines[0].keys().copied().collect();
    assert_eq!(fields, ["epoch", "message", "peer_id"]);
    assert_eq!(lines[0]["epoch"], EPOCH);
    assert_eq!(lines[0]["peer_id"], rig.computer.public().fingerprint());
    assert!(!lines[0]["message"].contains(ORIGIN_INCARNATION));
}
