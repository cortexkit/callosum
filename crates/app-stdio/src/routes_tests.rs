use std::time::Duration;

use cortexkit_fed_client::ClientStore;
use fed_core::rdv::RegistryChange;
use tokio::time::timeout;

use super::*;
use crate::test_rows::{delta, key, row, sign_in, snapshot, tombstone};

const HINT: &str = "192.0.2.1:9444";

/// Routes of a device that has joined an account, and that account's binding.
fn joined() -> (Routes, String) {
    let store = Arc::new(MemoryStore::new());
    let account = sign_in(&store);
    let engine = Arc::new(ClientCoordinator::new(store.clone()));
    let identity = Arc::new(DeviceKeypair::generate().unwrap());
    (Routes::new(identity, store, engine), account)
}

fn given(addresses: &[&str]) -> Hints {
    Hints::Given(addresses.iter().map(|one| (*one).into()).collect())
}

fn networks(own: &[&str]) -> Vec<PrivateSubnet> {
    own.iter()
        .map(|address| PrivateSubnet::new(address.parse().unwrap(), 24).unwrap())
        .collect()
}

fn direct(routes: &Routes, peer: PublicKey, hints: &Hints) -> Option<Vec<String>> {
    let plan = routes.plan(peer, hints)?;
    Some(plan.direct.iter().map(str::to_owned).collect())
}

#[tokio::test]
async fn the_device_list_adds_addresses_and_ends_the_dialing() {
    let (routes, account) = joined();
    routes.moved_to(networks(&["192.168.1.5"]));
    let peer = key();
    routes.store.pin_peer(peer).unwrap();
    let hints = given(&[HINT]);
    assert_eq!(direct(&routes, peer, &hints).unwrap(), [HINT]);

    routes
        .store
        .apply_registry_view(
            &account,
            snapshot(vec![row(
                peer,
                &["192.168.1.7:9444", "not-an-address"],
                false,
            )]),
        )
        .unwrap();
    assert_eq!(
        direct(&routes, peer, &hints).unwrap(),
        ["192.168.1.7:9444", HINT]
    );

    routes.connect(peer, hints).unwrap();
    let mut computer = routes.computer();
    let Computer::Linked(link) = computer.borrow_and_update().clone() else {
        panic!("a listed computer is dialed");
    };
    let waiting = tokio::spawn(async move { link.session().await.map(drop) });

    for (update, linked) in [
        (delta(RegistryChange::Removed, row(peer, &[], false)), false),
        (
            delta(
                RegistryChange::Added,
                row(peer, &["192.168.1.7:9444"], false),
            ),
            true,
        ),
        (tombstone(peer), false),
    ] {
        routes.store.apply_registry_view(&account, update).unwrap();
        routes.refresh();
        assert_eq!(
            matches!(&*computer.borrow_and_update(), Computer::Linked(_)),
            linked
        );
    }
    assert!(matches!(&*computer.borrow(), Computer::Removed));
    routes.engine.shutdown().await;
    timeout(Duration::from_secs(30), waiting)
        .await
        .expect("a stopped link still waits")
        .unwrap()
        .unwrap_err();
}

#[test]
fn a_device_that_serves_nobody_is_not_dialed() {
    let (routes, account) = joined();
    let peer = key();
    let mut app = row(peer, &["192.0.2.7:9444"], false);
    app.capabilities.clear();
    routes
        .store
        .apply_registry_view(&account, snapshot(vec![app]))
        .unwrap();
    assert!(direct(&routes, peer, &given(&[HINT])).is_none());
}

#[test]
fn a_paired_computer_is_tried_where_its_addresses_can_lead_to_it() {
    let (routes, account) = joined();
    let peer = key();
    let (home, office) = ("192.168.1.7:9444", "10.0.0.7:9444");
    let hints = Hints::Learned(vec![home.into(), "127.0.0.1:9444".into()]);
    let now = |routes: &Routes| direct(routes, peer, &hints).unwrap();
    assert!(now(&routes).is_empty());
    assert!(routes.moved_to(networks(&["192.168.1.5"])));
    assert!(!routes.moved_to(networks(&["192.168.1.5"])));
    assert_eq!(now(&routes), [home]);

    routes
        .store
        .apply_registry_view(&account, snapshot(vec![row(peer, &[office, home], false)]))
        .unwrap();
    assert_eq!(now(&routes), [home, office]);
    assert_eq!(routes.plan(peer, &hints).unwrap().direct.routed(), [office]);
    // A given address is always tried, and then nothing is routed.
    let given = given(&["127.0.0.1:9444"]);
    assert_eq!(
        direct(&routes, peer, &given).unwrap(),
        [home, "127.0.0.1:9444"]
    );
}

#[tokio::test]
async fn the_link_follows_this_devices_networks() {
    let (routes, _) = joined();
    let routes = Arc::new(routes);
    let peer = key();
    routes.store.pin_peer(peer).unwrap();
    let home = "192.168.1.7:9444";
    routes
        .connect(peer, Hints::Learned(vec![home.into()]))
        .unwrap();
    let planned = || {
        let paired = routes.paired();
        paired.as_ref().unwrap().plan.clone().unwrap().direct
    };
    assert!(planned().is_empty());
    let following = tokio::spawn(follow_networks(Arc::downgrade(&routes), || {
        networks(&["192.168.1.5"])
    }));
    timeout(Duration::from_secs(30), async {
        while planned().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the networks never reached the link");
    assert_eq!(planned().near(), [home]);
    following.abort();
    routes.engine.shutdown().await;
}

#[test]
fn only_the_lower_key_uses_the_relay() {
    let (routes, account) = joined();
    let own = routes.identity.public();
    let mut seen = [false; 2];
    while seen != [true; 2] {
        let peer = key();
        let lower = lower_pubkey_initiates(own, peer);
        let store = &routes.store;
        store
            .apply_registry_view(&account, snapshot(vec![row(peer, &[], true)]))
            .unwrap();
        if routes.relay.get().is_none() {
            assert!(
                !routes.plan(peer, &given(&[])).unwrap().relay,
                "no relay was lent"
            );
            let (relay, _requests) = cortexkit_fed_client::control::relay_control_channel();
            routes.lend_relay(relay);
        }
        assert_eq!(routes.plan(peer, &given(&[])).unwrap().relay, lower);
        seen[usize::from(lower)] = true;
    }
}

#[test]
fn every_status_without_a_connection_has_a_name() {
    use AwayReason::*;
    let named = [
        (Restarting, "restarting"),
        (NoNetwork, "no_network"),
        (NotAnswering, "not_answering"),
        (ClosedWithoutAnswer, "closed_without_answer"),
        (RemovedByComputer, "removed_by_computer"),
        (NotPaired, "not_paired"),
        (Failed, "failed"),
    ];
    for (reason, name) in named {
        assert_eq!(reason_name(&LinkStatus::Away(reason)), Some(name));
    }
    assert_eq!(reason_name(&LinkStatus::Connecting), Some("connecting"));
    assert_eq!(reason_name(&LinkStatus::Connected), None);
}
