use super::*;

// Limits are kept per peer for the life of the process, but a peer that holds
// nothing a new entry would not is forgotten when another peer first
// subscribes, so the map does not keep every peer ever seen.
#[test]
fn idle_peers_with_refilled_buckets_are_forgotten() {
    const PEERS: usize = 100;
    let limits = SubscriptionLimits::new();
    let start = Instant::now();
    for peer in 0..PEERS {
        assert!(limits.take_open_budget(&format!("peer-{peer}"), MODULE, WATCH, 16, start));
    }
    assert_eq!(limits.tracked_peers(), PEERS);
    // One token refills in two seconds, so every bucket is full again.
    let later = start + Duration::from_secs(3);
    assert!(limits.take_open_budget("newcomer", MODULE, WATCH, 16, later));
    assert_eq!(
        limits.tracked_peers(),
        1,
        "only the peer that just subscribed is still tracked"
    );
}

// Forgetting a peer must reset none of its limits: a peer whose bucket is
// still partly spent keeps its entry, and stays refused.
#[test]
fn a_peer_with_a_spent_bucket_is_not_forgotten() {
    let limits = SubscriptionLimits::new();
    let now = Instant::now();
    while limits.take_open_budget("spender", MODULE, WATCH, 16, now) {}
    assert!(limits.take_open_budget("newcomer", MODULE, WATCH, 16, now));
    assert_eq!(limits.tracked_peers(), 2);
    assert!(
        !limits.take_open_budget("spender", MODULE, WATCH, 16, now),
        "a newcomer must not refill another peer's bucket"
    );
}

// A peer with a live subscription keeps its entry, and so its count, even
// once its bucket has refilled.
#[test]
fn a_peer_with_a_live_subscription_is_not_forgotten() {
    let limits = SubscriptionLimits::new();
    let routes: Arc<dyn WatchRoutes> = test_support::ScriptedRoutes::new();
    let start = Instant::now();
    assert!(limits.take_open_budget("holder", MODULE, WATCH, 16, start));
    let slot = limits
        .reserve("holder", MODULE, 16, 16, &routes)
        .expect("under the caps");
    assert!(limits.take_open_budget(
        "newcomer",
        MODULE,
        WATCH,
        16,
        start + Duration::from_secs(3)
    ));
    assert_eq!(limits.live("holder"), 1);
    assert!(limits.route_open("holder", MODULE));
    drop(slot);
    assert_eq!(limits.live("holder"), 0);
}

/// A notice lane that holds every notice it was handed, unwritten, until the
/// test writes it: a session that stays up but does not get round to the
/// notices.
#[derive(Default)]
struct HeldLane {
    unwritten: StdMutex<VecDeque<oneshot::Sender<()>>>,
    discarded: AtomicBool,
}

impl HeldLane {
    fn held(&self) -> usize {
        self.unwritten.lock().unwrap().len()
    }

    /// Write the oldest held notice.
    fn write_one(&self) {
        let written = self
            .unwritten
            .lock()
            .unwrap()
            .pop_front()
            .expect("a notice is held");
        let _ = written.send(());
    }
}

impl NoticeLane for HeldLane {
    fn try_send(&self, body: Vec<u8>) -> Result<oneshot::Receiver<()>, NoticeSendError> {
        if self.discarded.load(Ordering::SeqCst) {
            return Err(NoticeSendError::Ended(body));
        }
        let (written, receipt) = oneshot::channel();
        self.unwritten.lock().unwrap().push_back(written);
        Ok(receipt)
    }

    fn discard(&self) {
        self.discarded.store(true, Ordering::SeqCst);
        self.unwritten.lock().unwrap().clear();
    }
}

struct HeldLaneWire {
    inner: RecordingWire,
    lane: Arc<HeldLane>,
}

#[async_trait::async_trait]
impl SubscriptionWire for HeldLaneWire {
    async fn send(&self, header: FedHeader, body: Vec<u8>) {
        self.inner.send(header, body).await;
    }

    fn notice_lane(&self, _id: u64) -> Arc<dyn NoticeLane> {
        Arc::clone(&self.lane) as Arc<dyn NoticeLane>
    }
}

fn held_lane_fixture() -> (Fixture, Arc<HeldLane>) {
    let expose = vec![operation(MODULE, WATCH)];
    let peer = peer(&expose, 16);
    let limits = SubscriptionLimits::new();
    let (store, dir) = temp_store();
    let (sent_tx, sent) = mpsc::unbounded_channel();
    let lane = Arc::new(HeldLane::default());
    let wire = Arc::new(HeldLaneWire {
        inner: RecordingWire {
            sent: sent_tx,
            dir: dir.clone(),
            limits: Arc::clone(&limits),
            peer_fp: peer.public_key.fingerprint(),
        },
        lane: Arc::clone(&lane),
    });
    let fixture = Fixture::with_wire(
        peer,
        limits,
        ScriptedAuthority::verified(expose),
        quota_catalog(WireConcurrency::ModuleManaged),
        (store, dir),
        (wire, sent),
        PEER_MAX_BODY_BYTES,
    );
    (fixture, lane)
}

/// The next frame, with no time limit of its own: in paused time a limit
/// would expire before the relay's own, longer wait does.
async fn next_frame(fixture: &mut Fixture) -> Sent {
    fixture.sent.recv().await.expect("the relay's wire is gone")
}

/// Open subscription 1 and have its module send three notices that the
/// session takes into its lane but never writes.
async fn open_with_held_notices(
    fixture: &mut Fixture,
    lane: &HeldLane,
) -> Arc<test_support::WatchProbe> {
    let probe = fixture.open(1).await;
    for seq in 0..3 {
        probe.notify(format!("notice {seq}").into_bytes());
    }
    eventually(|| lane.held() == 3).await;
    probe
}

#[tokio::test]
async fn notice_receipts_stay_bounded_when_the_writer_drains_whole_batches() {
    const LANE_DEPTH: usize = 8;
    let (mut fixture, lane) = held_lane_fixture();
    fixture.open(1).await;
    let served = match fixture.relay.entries().get(&1) {
        Some(Entry::Open(served)) => Arc::clone(served),
        _ => panic!("the subscription was not opened"),
    };
    // Drive each refill synchronously so the writer finishes the whole batch
    // before the next refill and only one receipt wakes the pump between turns.
    let mut written = LanedNotices::new();
    for batch in 0..4 {
        for notice in 0..LANE_DEPTH {
            assert!(fixture
                .relay
                .push_notice(&served, vec![(batch * LANE_DEPTH + notice) as u8]));
        }
        fixture.relay.fill_lane(&mut written);
        assert_eq!(lane.held(), LANE_DEPTH, "refill all available slots");
        assert_eq!(
            written.len(),
            LANE_DEPTH,
            "receipt count after refill {batch}"
        );
        for _ in 0..LANE_DEPTH {
            lane.write_one();
        }
        written.next().await.unwrap().left_lane();
    }
    fixture.relay.fill_lane(&mut written);
    assert!(written.is_empty());
    assert_eq!(served.queue().in_lane, 0);
    fixture.cleanup();
}

// A `completed` or `module_error` end waits for the module's last notices,
// but not forever: when none of them is written for the stall limit while
// the session stays up, they are discarded and the subscription ends
// `lagged`, once, with no body, and health counts a lagged end.
#[tokio::test(start_paused = true)]
async fn an_end_whose_notices_are_never_written_ends_lagged_after_the_stall_limit() {
    for end in [
        ModuleWatchEnd::Completed,
        ModuleWatchEnd::ModuleError(module_error_body("quota_gone", "bye")),
    ] {
        let (mut fixture, lane) = held_lane_fixture();
        let probe = open_with_held_notices(&mut fixture, &lane).await;
        let ended_at = Instant::now();
        probe.end(end);
        let sent = next_frame(&mut fixture).await;
        assert_eq!(
            sent.header,
            FedHeader::End {
                id: 1,
                reason: END_LAGGED.to_string()
            }
        );
        assert!(sent.body.is_empty(), "a lagged end carries no body");
        assert_eq!(
            sent.audit.last(),
            Some(&(DECISION_ENDED.to_string(), Some(END_LAGGED.to_string()))),
            "the ended row records the reason that was sent"
        );
        assert!(
            ended_at.elapsed() >= DRAIN_STALL_LIMIT,
            "gave up after {:?}",
            ended_at.elapsed()
        );
        assert_eq!(lane.held(), 0, "the unwritten notices were discarded");
        assert_eq!(fixture.health_counts(), (0, 1, 0));
        fixture.nothing_sent();
        fixture.cleanup();
    }
}

// The stall limit starts afresh with every notice written, so a phone that
// takes the last notices slowly, a little faster than the limit each, still
// gets all of them and `end {completed}`, however long that takes in total.
#[tokio::test(start_paused = true)]
async fn an_end_waits_for_a_slow_phone_that_keeps_taking_notices() {
    let (mut fixture, lane) = held_lane_fixture();
    let probe = open_with_held_notices(&mut fixture, &lane).await;
    let ended_at = Instant::now();
    probe.end(ModuleWatchEnd::Completed);
    let gap = DRAIN_STALL_LIMIT - Duration::from_secs(40);
    for _ in 0..3 {
        tokio::time::sleep(gap).await;
        lane.write_one();
    }
    let sent = next_frame(&mut fixture).await;
    assert_eq!(
        sent.header,
        FedHeader::End {
            id: 1,
            reason: END_COMPLETED.to_string()
        }
    );
    assert!(ended_at.elapsed() >= gap * 3);
    assert!(ended_at.elapsed() > DRAIN_STALL_LIMIT);
    assert_eq!(fixture.health_counts(), (0, 0, 0));
    fixture.nothing_sent();
    fixture.cleanup();
}

/// `peers.<name>.subscriptions_live` in `health`.
fn live_in_health(health: &HealthState, peer: &Peer) -> u64 {
    health.snapshot()["peers"][&peer.name]["subscriptions_live"]
        .as_u64()
        .expect("health counts the peer's subscriptions")
}

// A relay dropped without `close_session` (a session task that returned
// early or was aborted) still takes its subscriptions off the peer's live
// count in health.
#[tokio::test]
async fn a_relay_dropped_without_closing_its_session_gives_back_the_health_count() {
    let mut fixture = Fixture::new(16);
    let _first = fixture.open(1).await;
    let _second = fixture.open(2).await;
    assert_eq!(live_in_health(&fixture.health, &fixture.peer), 2);
    let Fixture {
        relay,
        health,
        peer,
        store,
        dir,
        ..
    } = fixture;
    drop(relay);
    eventually(|| live_in_health(&health, &peer) == 0).await;
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

// Opening an app opens all of its lists at once. While the store is busy with
// the first row the others arrive, and they share the next commit instead of
// waiting for one disk flush each. Every `open` still goes out only after its
// own row is written.
#[tokio::test]
async fn lists_opened_at_once_share_the_commits_of_their_rows() {
    const LISTS: u64 = 9;
    let mut fixture = Fixture::new(16);
    let commits = fixture.store.count_writer_commits();
    let busy = fixture.store.occupy_writer_for_test();
    for id in 1..=LISTS {
        fixture.subscribe(id).await;
    }
    eventually(|| {
        let entries = fixture.relay.entries();
        entries.len() == LISTS as usize
            && entries
                .values()
                .all(|entry| matches!(entry, Entry::Opening { .. }))
    })
    .await;
    fixture.nothing_sent();
    drop(busy);

    let mut opened = std::collections::BTreeSet::new();
    for _ in 0..LISTS {
        let sent = fixture.next().await;
        let FedHeader::Open { id } = sent.header else {
            panic!("unexpected frame {sent:?}");
        };
        assert_eq!(
            sent.audit,
            vec![(DECISION_OPENED.to_string(), None)],
            "the opened row must exist before open is sent"
        );
        opened.insert(id);
    }
    assert_eq!(opened, (1..=LISTS).collect());
    let commits = commits.load(Ordering::SeqCst);
    assert!(commits <= 3, "{LISTS} lists took {commits} commits");
    fixture.cleanup();
}

// The task that writes audit rows works for every session. If it breaks, the
// lists that wait for it still open, and the next rows are written again.
#[tokio::test]
async fn a_broken_audit_task_holds_up_no_list() {
    let mut fixture = Fixture::new(16);
    crate::blocking::fault::arm_panic("audit group append");
    fixture.subscribe(1).await;
    assert_eq!(fixture.next().await.header, FedHeader::Open { id: 1 });
    assert!(audit_rows(&fixture.dir, 1).is_empty());
    fixture.subscribe(2).await;
    fixture.expect_open(2).await;
    fixture.cleanup();
}

// A panic while the rows of one group are written costs only those rows. The ones
// that arrived meanwhile are written before their list opens, and health counts the
// gap.
#[tokio::test]
async fn a_panic_in_one_group_of_audit_rows_costs_no_row_of_another_list() {
    let mut fixture = Fixture::new(16);
    let (entered, writing) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel::<()>();
    fixture.store.fault_hooks().arm_callback(
        crate::store::FaultPoint::BeforeAuditBatchCommit,
        move || {
            let _ = entered.send(());
            let _ = held.recv();
            panic!("injected panic in the write of an audit group");
        },
    );
    fixture.subscribe(1).await;
    writing.await.unwrap();
    fixture.subscribe(2).await;
    eventually(|| matches!(fixture.relay.entries().get(&2), Some(Entry::Opening { .. }))).await;
    // The row of the second list is queued right after that.
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(release);

    let mut opened = std::collections::BTreeMap::new();
    for _ in 0..2 {
        let sent = fixture.next().await;
        let FedHeader::Open { id } = sent.header else {
            panic!("unexpected frame {sent:?}");
        };
        opened.insert(id, sent.audit);
    }
    assert_eq!(
        opened,
        std::collections::BTreeMap::from([
            (1, vec![]),
            (2, vec![(DECISION_OPENED.to_string(), None)]),
        ])
    );
    assert_eq!(fixture.store.audit_write_health().failed_commits, 1);
    fixture.cleanup();
}

// Ending every subscription of a session together (rotation, the daemon's
// drain, the session closing) writes all of their ended rows in a single
// transaction, and still sends each `end` after its row, in id order.
#[tokio::test]
async fn ending_every_subscription_writes_their_rows_in_one_transaction() {
    const OPEN: u64 = 8;
    let mut fixture = Fixture::new(16);
    let mut probes = Vec::new();
    for id in 1..=OPEN {
        probes.push(fixture.open(id).await);
    }
    let commits = fixture.store.count_writer_commits();
    fixture.relay.end_all(END_DRAINING).await;
    for id in 1..=OPEN {
        fixture.expect_end(id, END_DRAINING).await;
    }
    assert_eq!(
        commits.load(Ordering::SeqCst),
        1,
        "the {OPEN} ended rows are one commit"
    );
    for id in 1..=OPEN {
        let decisions: Vec<_> = full_audit_rows(&fixture.dir, id)
            .into_iter()
            .map(|row| (row.decision, row.outcome))
            .collect();
        assert_eq!(
            decisions,
            vec![
                (DECISION_OPENED.to_string(), None),
                (DECISION_ENDED.to_string(), Some(END_DRAINING.to_string())),
            ]
        );
    }
    assert!(probes.iter().all(|probe| probe.unsubscribed()));
    assert_eq!(fixture.limits.live(&fixture.fp()), 0);
    assert_eq!(fixture.health_counts(), (0, 0, 0));
    fixture.nothing_sent();
    fixture.cleanup();
}

// A `completed` or `module_error` end that is still waiting for its notices
// stays open to every other end: a narrowing during the wait discards the
// backlog and ends it `not_exposed`, a rotation ends it `rotating`, and a
// session close records `session_closed` without a frame.
#[tokio::test]
async fn a_draining_module_end_still_yields_to_revocation_rotation_and_close() {
    for trigger in [END_NOT_EXPOSED, END_ROTATING, END_SESSION_CLOSED] {
        let (mut fixture, lane) = held_lane_fixture();
        let probe = open_with_held_notices(&mut fixture, &lane).await;
        probe.end(ModuleWatchEnd::Completed);
        // The end has begun: it gives the limits back before it waits.
        eventually(|| fixture.limits.live(&fixture.fp()) == 0).await;
        match trigger {
            END_NOT_EXPOSED => fixture
                .authority
                .change(|authority| authority.static_expose = Arc::from([])),
            END_ROTATING => fixture.relay.end_all(END_ROTATING).await,
            _ => fixture.relay.close_session(false).await,
        }
        let ended = (DECISION_ENDED.to_string(), Some(trigger.to_string()));
        if trigger == END_SESSION_CLOSED {
            eventually(|| {
                audit_rows(&fixture.dir, 1)
                    .iter()
                    .any(|(decision, _)| decision == DECISION_ENDED)
            })
            .await;
            assert_eq!(audit_rows(&fixture.dir, 1).last(), Some(&ended));
        } else {
            let sent = fixture.next().await;
            assert_eq!(
                sent.header,
                FedHeader::End {
                    id: 1,
                    reason: trigger.to_string()
                }
            );
            assert_eq!(sent.audit.last(), Some(&ended), "{trigger}");
        }
        assert_eq!(lane.held(), 0, "{trigger}: the backlog was discarded");
        fixture.nothing_sent();
        fixture.cleanup();
    }
}
