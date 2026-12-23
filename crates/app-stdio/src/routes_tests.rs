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

fn direct(routes: &Routes, peer: PublicKey) -> Option<Vec<String>> {
    routes.plan(peer, &[HINT.into()]).map(|plan| plan.direct)
}

#[tokio::test]
async fn the_device_list_adds_addresses_and_ends_the_dialing() {
    let (routes, account) = joined();
    let peer = key();
    routes.store.pin_peer(peer).unwrap();
    assert_eq!(direct(&routes, peer).unwrap(), [HINT]);

    routes
        .store
        .apply_registry_view(
            &account,
            snapshot(vec![row(
                peer,
                &["192.0.2.7:9444", "not-an-address"],
                false,
            )]),
        )
        .unwrap();
    assert_eq!(direct(&routes, peer).unwrap(), ["192.0.2.7:9444", HINT]);

    routes.connect(peer, vec![HINT.into()]).unwrap();
    let mut computer = routes.computer();
    let Computer::Linked(link) = computer.borrow_and_update().clone() else {
        panic!("a listed computer is dialed");
    };
    let waiting = tokio::spawn(async move { link.session().await.map(drop) });

    for (update, linked) in [
        (delta(RegistryChange::Removed, row(peer, &[], false)), false),
        (
            delta(RegistryChange::Added, row(peer, &["192.0.2.7:9444"], false)),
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
    assert!(direct(&routes, peer).is_none());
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
            assert!(!routes.plan(peer, &[]).unwrap().relay, "no relay was lent");
            let (relay, _requests) = cortexkit_fed_client::control::relay_control_channel();
            routes.lend_relay(relay);
        }
        assert_eq!(routes.plan(peer, &[]).unwrap().relay, lower);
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
        (NotPaired, "not_paired"),
        (RecordMismatch, "record_mismatch"),
        (Failed, "failed"),
    ];
    for (reason, name) in named {
        assert_eq!(reason_name(&LinkStatus::Away(reason)), Some(name));
    }
    assert_eq!(reason_name(&LinkStatus::Connecting), Some("connecting"));
    assert_eq!(reason_name(&LinkStatus::Connected), None);
}
