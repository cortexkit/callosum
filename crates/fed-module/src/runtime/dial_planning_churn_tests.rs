// Work the connection manager and the peer link repeat on every dial, turn or
// send.
//
// Each test drives the production function and pins how often it builds a dial
// plan, leaves the async worker for a blocking SQLite read, or how long it
// holds an origin call on a full session queue.

use super::*;

fn fresh_public_candidate(addr: &str, now_ms: u64) -> Candidate {
    Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::Observed,
        addr: Some(addr.to_string()),
        generation: DecimalString::new("1").unwrap(),
        observed_at_ms: DecimalString::new(now_ms.to_string()).unwrap(),
        expires_at_ms: DecimalString::new((now_ms + 600_000).to_string()).unwrap(),
    }
}

/// An address the peer advertised both in its stored registry row and in a
/// live offer is one dial target. Planning each candidate on its own dialled it
/// twice, and rebuilt the plan, the local private-subnet snapshot and the
/// peer-verification lookup once per candidate.
#[test]
fn stored_and_live_copies_of_one_address_plan_one_dial() {
    let (root, shared) = catalog_test_shared("dial-plan-dedup", vec![]);
    let manager = registry_test_manager(shared);
    let now_ms = unix_now_ms();
    manager
        .runtime
        .shared
        .store
        .rdv_upsert_candidates(
            manager.peer().public_key,
            &[
                fresh_public_candidate("8.8.8.20:7841", now_ms),
                fresh_public_candidate("8.8.8.21:7841", now_ms),
            ],
        )
        .unwrap();
    let received_at = tokio::time::Instant::now();
    let offers = ["8.8.8.20:7841", "8.8.8.22:7841"].map(|addr| LiveOffer {
        candidate: fresh_public_candidate(addr, now_ms),
        received_at,
    });

    let builds_before = dial_plan_builds();
    // The store stamps each row's receipt time when it is written, and a
    // receipt later than "now" reads as stale, so read the clock after it.
    let set = CandidateSet::refresh_with_clocks(
        &manager.runtime.shared,
        manager.peer(),
        &offers,
        unix_now_ms(),
        received_at,
    );
    let builds = dial_plan_builds() - builds_before;

    let mut planned = set
        .direct
        .iter()
        .filter(|candidate| matches!(candidate.kind, DirectCandidateKind::Rendezvous(_)))
        .map(|candidate| (candidate.addr.clone().unwrap(), candidate.source))
        .collect::<Vec<_>>();
    planned.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        planned,
        [
            (
                "8.8.8.20:7841".to_string(),
                CandidateSource::PersistedDiscovery
            ),
            (
                "8.8.8.21:7841".to_string(),
                CandidateSource::PersistedDiscovery
            ),
            ("8.8.8.22:7841".to_string(), CandidateSource::LiveOffer),
        ],
        "an address both stored and offered live must be dialled once"
    );
    assert_eq!(
        builds, 1,
        "one candidate refresh must build one dial plan, not one per candidate"
    );

    manager.runtime.shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// A local address with nothing listening, so a connect to it is refused at
/// once.
async fn refused_local_addr() -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr.to_string()
}

async fn dial_once(
    fixture: &RelayManagerFixture,
    candidates: &[DirectCandidate],
    relay_control: Option<RelayControlHandle>,
) -> (bool, usize) {
    let hops_before = manager_blocking_hops();
    let raw = ConnectionManager::dial_candidates_with(
        Arc::clone(&fixture.shared.keypair),
        Arc::clone(&fixture.shared.store),
        fixture.manager.peer().public_key,
        fixture.manager.peer().name.clone(),
        candidates,
        (relay_control, fixture.shared.shutdown.clone()),
        Arc::clone(&fixture.manager.runtime.admission),
    )
    .await;
    (raw.is_some(), manager_blocking_hops() - hops_before)
}

/// Each direct candidate costs one admission read, taken just before its
/// connect. Every read is a blocking-pool hop and a SQLite query. A second
/// read with only synchronous work before the connect could catch a revocation
/// landing in those microseconds, but the race stays open just after it either
/// way, so it is not worth a second hop.
#[tokio::test]
async fn direct_dial_reads_admission_once_per_candidate() {
    let fixture = dormant_relay_test_manager("dial-admission-direct");
    let candidates =
        [refused_local_addr().await, refused_local_addr().await].map(|addr| DirectCandidate {
            source: CandidateSource::LiveOffer,
            kind: DirectCandidateKind::Rendezvous(CandidateKind::Public),
            provenance: Some(CandidateProvenance::Observed),
            addr: Some(addr),
        });
    let (connected, hops) = dial_once(&fixture, &candidates, None).await;
    assert!(!connected, "nothing listens on either candidate");
    assert_eq!(
        hops, 2,
        "two refused direct candidates must cost one admission read each"
    );
    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(&fixture.root).ok();
}

/// A relay candidate reads admission once before asking for a grant and once
/// after it, since the grant request awaits. Here the grant fails, so only the
/// first read happens.
#[tokio::test]
async fn relay_dial_reads_admission_once_before_the_grant_request() {
    let fixture = dormant_relay_test_manager("dial-admission-relay");
    let (relay_control, relay_requests) = crate::rdv_relay::relay_control_channel();
    // With no receiver the grant request fails at once.
    drop(relay_requests);
    let candidates = [DirectCandidate {
        source: CandidateSource::LiveOffer,
        kind: DirectCandidateKind::Rendezvous(CandidateKind::Relay),
        provenance: Some(CandidateProvenance::Observed),
        addr: None,
    }];
    let (connected, hops) = dial_once(&fixture, &candidates, Some(relay_control)).await;
    assert!(!connected, "the relay grant cannot be obtained");
    assert_eq!(
        hops, 1,
        "a relay dial must read admission once before its grant request"
    );
    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(&fixture.root).ok();
}

/// Each `run` turn opens with the tombstone and membership checks. Both are
/// read in one blocking-pool hop, and the answers are the ones the separate
/// reads gave.
#[tokio::test]
async fn run_turn_gate_reads_tombstone_and_membership_in_one_hop() {
    let fixture = dormant_relay_test_manager("turn-gate-hops");
    let manager = &fixture.manager;

    let hops_before = manager_blocking_hops();
    let unlisted = manager.turn_gate_async().await;
    let hops = manager_blocking_hops() - hops_before;
    assert_eq!(
        unlisted,
        TurnGate::Membership(PeerMembershipStatus::Refused),
        "a static peer with no stored roster row is refused"
    );
    assert_eq!(
        hops, 1,
        "the tombstone and membership reads must share one blocking-pool hop"
    );

    fixture
        .shared
        .store
        .roster_commit(
            manager.peer().public_key,
            RosterEntry::local(LocalTrust::Verified, 1),
        )
        .unwrap();
    assert_eq!(
        manager.turn_gate_async().await,
        TurnGate::Membership(PeerMembershipStatus::Allowed)
    );

    manager.runtime.admission.publish_tombstone();
    assert_eq!(manager.turn_gate_async().await, TurnGate::Tombstoned);

    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(&fixture.root).ok();
}

async fn fill_command_queue(handle: &SessionHandle) {
    loop {
        // Tokio's cooperative budget can make a send report Pending while the
        // queue still has room; `unconstrained` lifts it so Pending means full.
        let send = tokio::task::unconstrained(handle.send(outbound_catalog(1)));
        tokio::pin!(send);
        if futures_util::poll!(send.as_mut()).is_pending() {
            break;
        }
    }
}

/// An origin call waits for a slot on a back-pressured session only until its
/// deadline, then answers Busy, as it does while parked for a missing session.
/// A control frame, sent with a zero budget, keeps waiting for a slot: that
/// budget means "do not park on a missing session", and a dropped cancel
/// would leave the peer running the call.
#[tokio::test]
async fn origin_call_on_a_full_session_queue_answers_busy_at_its_deadline() {
    let (driver, handle, _remote) = unpolled_session().await;
    let link = PeerLinkHandle::new();
    link.install_with_generation(handle.clone(), 3);
    fill_command_queue(&handle).await;

    let stamp = std::sync::OnceLock::new();
    let call = OutboundFrame {
        header_json: br#"{"type":"call"}"#.to_vec(),
        body: Vec::new(),
    };
    let outcome = timeout(
        Duration::from_secs(10),
        link.send_stamped(call, None, Duration::from_millis(100), Some(&stamp)),
    )
    .await
    .expect("a back-pressured session held an origin call past its deadline");
    assert_eq!(outcome, Err(PeerLinkSendError::Busy));
    assert_eq!(stamp.get(), None, "the call never reached a queue");

    let control = link.send(outbound_catalog(5));
    tokio::pin!(control);
    assert!(
        timeout(Duration::from_millis(200), &mut control)
            .await
            .is_err(),
        "a zero-budget control frame must keep waiting for a queue slot"
    );
    drop(driver);
}
