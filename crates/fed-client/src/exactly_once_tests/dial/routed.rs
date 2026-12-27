//! Addresses in private networks that this device isn't in. Everything runs on
//! in-memory streams and a paused clock, so the times are exact.

use super::{
    racing::{Rig, Site},
    *,
};
use cortexkit_fed_client::{
    control::{RelayControlError, RelayControlReceiver},
    AwayReason, LinkCheck, LinkStatus, ReconnectingSession,
};
use fed_core::rdv::{
    direct_addresses, Candidate, CandidateKind, CandidateProvenance, DirectAddresses,
    PrivateSubnet, RegistryRow,
};
use tokio::time::Instant;

const NEAR: &str = "192.168.1.20:9444";
const PUBLIC: &str = "1.1.1.1:9444";
const ROUTED: [&str; 2] = ["10.0.0.20:9444", "10.0.0.21:9444"];
const HOME: &str = "192.168.1.5";
const LEFT_OUT: Duration = Duration::from_secs(5 * 60);

/// What an app passes on for a computer that lists these addresses, while this
/// device has the address `own`.
fn listed(addresses: &[&str], own: &str) -> DirectAddresses {
    let candidate = |address: &&str| Candidate {
        kind: if *address == PUBLIC {
            CandidateKind::Public
        } else {
            CandidateKind::Lan
        },
        provenance: CandidateProvenance::SelfReported,
        addr: Some((*address).into()),
        generation: 1.into(),
        observed_at_ms: 1.into(),
        expires_at_ms: 2.into(),
    };
    let row = RegistryRow {
        x25519_pubkey_hex: String::new(),
        ed25519_pubkey_hex: String::new(),
        name: "Computer".into(),
        platform: "linux".into(),
        capabilities: Vec::new(),
        candidates: addresses.iter().map(candidate).collect(),
        last_seen_ms: 1.into(),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: String::new(),
        supersession_generation: None,
    };
    let own = PrivateSubnet::new(own.parse().unwrap(), 24).unwrap();
    direct_addresses(&[], Some(&row), &[own])
}

/// A rig whose sites are the computer's listed addresses, seen from home.
fn rig(sites: &[(&str, Site)]) -> Rig {
    let mut rig = Rig::new(sites);
    let addresses: Vec<_> = sites.iter().map(|(address, _)| *address).collect();
    rig.config.direct = listed(&addresses, HOME);
    rig
}

/// The addresses opened since the last call.
fn take_opened(rig: &Rig) -> Vec<String> {
    let mut opened = rig.net.opened.lock().unwrap();
    opened.drain(..).map(|(address, _)| address).collect()
}

async fn dial(rig: &Rig) -> Result<OriginSession, LeafSessionError> {
    rig.client.dial_leaf(&rig.config).await
}

#[tokio::test(start_paused = true)]
async fn a_routed_goodbye_before_hello_reports_removal_by_the_computer() {
    let mut rig = rig(&[(ROUTED[0], Site::Computer)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let (mut stream, mut noise) = rig.authenticate().await;
    fed_core::session::send_bye_bounded(
        &mut stream,
        &mut noise,
        fed_core::session::RECIPIENT_TOMBSTONED_BYE,
        "",
    )
    .await
    .unwrap();
    drop(stream);
    assert_eq!(
        timeout(GUARD, link.wait_for_status_change(&LinkStatus::Connecting))
            .await
            .unwrap(),
        LinkStatus::Away(AwayReason::RemovedByComputer),
    );
}

/// Refuse the next relay request, and return how long after `start` it came.
async fn refuse_relay(requests: &mut RelayControlReceiver, start: Instant) -> u128 {
    let request = timeout(GUARD, requests.recv()).await.unwrap().unwrap();
    let after = start.elapsed().as_millis();
    let _ = request.response.send(Err(RelayControlError::Unavailable));
    after
}

#[tokio::test(start_paused = true)]
async fn routed_addresses_are_probed_together_after_all_others() {
    // Listed first, but tried last.
    let rig = rig(&[
        (ROUTED[0], Site::Dead),
        (ROUTED[1], Site::Dead),
        (NEAR, Site::Dead),
        (PUBLIC, Site::Dead),
    ]);
    let start = Instant::now();
    assert!(dial(&rig).await.is_err());
    let opened = rig.net.opened_after(start);
    assert_eq!(
        opened
            .iter()
            .map(|(address, at)| (address.as_str(), at / 10 * 10))
            .collect::<Vec<_>>(),
        [(NEAR, 0), (PUBLIC, 250), (ROUTED[0], 500), (ROUTED[1], 500)]
    );
    // Both of them share the time limit of one connect.
    assert_eq!(start.elapsed().as_millis() / 10 * 10, 2500);
}

#[tokio::test(start_paused = true)]
async fn a_computer_behind_a_router_is_reached() {
    let mut rig = rig(&[
        (NEAR, Site::Refused),
        (ROUTED[0], Site::Dead),
        (ROUTED[1], Site::Computer),
    ]);
    let client = Arc::clone(&rig.client);
    let config = rig.config.clone();
    let dialing = tokio::spawn(async move { client.dial_leaf(&config).await });
    let _peer = rig.accept().await;
    dialing.await.unwrap().unwrap();
    // The computer's address stays in use.
    take_opened(&rig);
    let client = Arc::clone(&rig.client);
    let config = rig.config.clone();
    let dialing = tokio::spawn(async move { client.dial_leaf(&config).await });
    let _peer = rig.accept().await;
    dialing.await.unwrap().unwrap();
    assert_eq!(take_opened(&rig), [NEAR, ROUTED[0], ROUTED[1]]);
}

#[tokio::test(start_paused = true)]
async fn the_relay_does_not_wait_for_routed_addresses() {
    for (sites, expected) in [
        // Nothing but routed addresses: the relay starts with them.
        (vec![(ROUTED[0], Site::Dead)], 0..50),
        (vec![(ROUTED[0], Site::Silent)], 0..50),
        // The near address fails at once, and only routed ones are left.
        (
            vec![(NEAR, Site::Refused), (ROUTED[0], Site::Silent)],
            0..50,
        ),
        (vec![(NEAR, Site::Dead), (ROUTED[0], Site::Dead)], 500..550),
    ] {
        let mut rig = rig(&sites);
        let mut requests = rig.with_relay();
        let start = Instant::now();
        let (after, result) = tokio::join!(refuse_relay(&mut requests, start), dial(&rig));
        assert!(result.is_err());
        assert!(expected.contains(&after), "{sites:?}: after {after} ms");
    }
}

#[tokio::test(start_paused = true)]
async fn at_most_one_routed_address_gets_a_handshake_in_a_round() {
    let rig = rig(&[(ROUTED[0], Site::Closes), (ROUTED[1], Site::Closes)]);
    for address in ROUTED {
        // Only an address that got a handshake is left out of the next round.
        assert!(dial(&rig).await.is_err());
        assert_eq!(take_opened(&rig), [address]);
    }
    assert!(matches!(
        dial(&rig).await,
        Err(LeafSessionError::NoCandidates)
    ));
    assert!(take_opened(&rig).is_empty());
}

#[tokio::test(start_paused = true)]
async fn only_a_failed_handshake_leaves_a_routed_address_out() {
    for (site, left_out) in [
        (Site::Closes, true),
        (Site::Silent, true),
        (Site::Foreign, true),
        (Site::Dead, false),
        (Site::Refused, false),
        (Site::NoRoute, false),
        (Site::HostDown, false),
    ] {
        let rig = rig(&[(ROUTED[0], site), (NEAR, site)]);
        for round in 0..2 {
            assert!(dial(&rig).await.is_err());
            let opened = take_opened(&rig);
            let expected: &[&str] = if round == 1 && left_out {
                // A near address is never left out.
                &[NEAR]
            } else {
                &[NEAR, ROUTED[0]]
            };
            assert_eq!(opened, expected, "{site:?}, round {round}");
        }
    }
}

/// A handshake that was dropped because another address won says nothing.
#[tokio::test(start_paused = true)]
async fn an_unfinished_handshake_leaves_no_routed_address_out() {
    let mut rig = rig(&[(ROUTED[0], Site::Silent), (NEAR, Site::Computer)]);
    let client = Arc::clone(&rig.client);
    let config = rig.config.clone();
    let dialing = tokio::spawn(async move { client.dial_leaf(&config).await });
    let mut near = timeout(GUARD, rig.incoming.recv()).await.unwrap().unwrap();
    // The routed address has accepted by now, and the handshake runs.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(take_opened(&rig), [NEAR, ROUTED[0]]);
    respond(
        &mut near,
        Arc::new(rig.computer.clone()),
        &[rig.leaf.public()],
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    drop(near);
    dialing.abort();
    let _ = dialing.await;
    rig.net.set(NEAR, Site::Refused);
    assert!(dial(&rig).await.is_err());
    assert_eq!(take_opened(&rig), [NEAR, ROUTED[0]]);
}

/// A link whose only address belongs to a stranger, after its first round, and
/// when that round began.
async fn refused_link(rig: &Rig) -> (ReconnectingSession<MemoryStore>, Instant) {
    let start = Instant::now();
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    let away = timeout(GUARD, link.wait_for_status_change(&LinkStatus::Connecting));
    // A stranger that closes the connection says nothing about the pairing.
    assert_eq!(
        away.await.unwrap(),
        LinkStatus::Away(AwayReason::NotAnswering)
    );
    assert_eq!(take_opened(rig), [ROUTED[0]]);
    (link, start)
}

#[tokio::test(start_paused = true)]
async fn a_left_out_address_comes_back_after_five_minutes() {
    let rig = rig(&[(ROUTED[0], Site::Closes)]);
    let (link, start) = refused_link(&rig).await;
    tokio::time::sleep_until(start + LEFT_OUT - Duration::from_millis(10)).await;
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(take_opened(&rig).is_empty());

    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(take_opened(&rig), [ROUTED[0]]);
}

#[tokio::test(start_paused = true)]
async fn only_another_own_network_brings_a_left_out_address_back_early() {
    let rig = rig(&[(ROUTED[0], Site::Closes)]);
    let (link, _) = refused_link(&rig).await;
    let moment = Duration::from_millis(5);

    // The path is the same after a check, with another list, and for a new
    // link of the same app.
    assert_eq!(link.check_now().await, LinkCheck::Dialing);
    tokio::time::sleep(moment).await;
    assert!(take_opened(&rig).is_empty());
    rig.net.set(ROUTED[1], Site::Refused);
    link.update_direct_candidates(listed(&ROUTED, HOME));
    tokio::time::sleep(moment).await;
    assert_eq!(take_opened(&rig), [ROUTED[1]]);
    link.close().await;
    drop(link);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    tokio::time::sleep(moment).await;
    assert!(take_opened(&rig).is_empty());

    // The same list from another network.
    link.update_direct_candidates(listed(&[ROUTED[0]], "192.168.7.5"));
    tokio::time::sleep(moment).await;
    assert_eq!(take_opened(&rig), [ROUTED[0]]);
}

#[tokio::test(start_paused = true)]
async fn an_equal_list_does_nothing_and_another_one_ends_the_wait() {
    let rig = rig(&[(NEAR, Site::Refused)]);
    let link = rig.client.reconnect_leaf(rig.config.clone()).unwrap();
    // Shortly after an attempt, when the next one is most of a minute away.
    tokio::time::sleep(Duration::from_secs(300)).await;
    take_opened(&rig);
    while take_opened(&rig).is_empty() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let moment = Duration::from_millis(5);
    link.update_direct_candidates(listed(&[NEAR], HOME));
    tokio::time::sleep(moment).await;
    assert!(take_opened(&rig).is_empty());

    let both = [NEAR, PUBLIC];
    rig.net.set(PUBLIC, Site::Refused);
    link.update_direct_candidates(listed(&both, HOME));
    tokio::time::sleep(moment).await;
    assert_eq!(take_opened(&rig), both);
    link.update_direct_candidates(vec![PUBLIC.to_owned()].into());
    tokio::time::sleep(moment).await;
    assert_eq!(take_opened(&rig), [PUBLIC]);
    // Only the networks differ: the device has moved.
    link.update_direct_candidates(listed(&[PUBLIC], HOME));
    tokio::time::sleep(moment).await;
    assert_eq!(take_opened(&rig), [PUBLIC]);
}
