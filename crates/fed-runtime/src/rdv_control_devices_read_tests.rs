use super::super::*;
use super::{test_runtime, RecordingMdnsPublisher};
use std::{collections::HashSet, net::IpAddr};

fn interface(name: &str, addresses: &[&str]) -> InterfaceRecord {
    InterfaceRecord {
        name: name.into(),
        index: 1,
        addresses: addresses
            .iter()
            .map(|address| address.parse::<IpAddr>().unwrap())
            .collect(),
        ipv4_subnets: Vec::new(),
        ipv6_subnets: Vec::new(),
        deprecated_addresses: HashSet::new(),
        temporary_addresses: HashSet::new(),
    }
}

#[test]
fn default_route_addresses_are_prioritized_without_reordering_each_group() {
    let (candidates, interfaces) = candidates_with_virtual_interfaces();
    let advertised = candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
        Ok(InterfaceTable {
            default_interface: "en0".into(),
            interfaces,
        })
    })
    .unwrap();

    assert_eq!(
        candidates.devices_read_lan_addrs(),
        [
            "192.168.1.33:7841",
            "192.168.1.34:7841",
            "10.211.55.2:7841",
            "10.37.129.2:7841",
        ],
        "default-route interface addresses must appear first"
    );
    assert_eq!(candidates.lan_candidates, advertised.lan_candidates);
    assert_eq!(candidates.public_candidates, advertised.public_candidates);
    let key = fed_core::identity::DeviceKeypair::generate()
        .unwrap()
        .public();
    assert_eq!(
        MdnsAdvertisement::from_candidates(&candidates, key),
        MdnsAdvertisement::from_candidates(&advertised, key)
    );
}

#[test]
fn missing_default_route_preserves_lan_address_order() {
    let (mut candidates, interfaces) = candidates_with_virtual_interfaces();
    let original = candidates.lan_addrs();
    for default in [None, Some("missing-interface")] {
        cache_inventory_lan_addrs(&mut candidates, default, &interfaces);
        assert_eq!(candidates.devices_read_lan_addrs(), original);
    }
}

fn candidates_with_virtual_interfaces() -> (CandidateSet, Vec<InterfaceRecord>) {
    let interfaces = vec![
        interface("vnic0", &["10.211.55.2"]),
        interface("vnic1", &["10.37.129.2"]),
        interface("utun0", &["100.80.1.1"]),
        interface("en0", &["192.168.1.33", "192.168.1.34"]),
    ];
    let candidates = local_candidate_advertisement_from_table(
        Some("[::]:7841"),
        ListenerFamilies {
            ipv4: true,
            ipv6: true,
        },
        &InterfaceTable {
            default_interface: "en0".into(),
            interfaces: interfaces.clone(),
        },
        Some("en0"),
    )
    .unwrap();
    assert!(
        !candidates
            .lan_addrs()
            .iter()
            .any(|addr| addr == "100.80.1.1:7841"),
        "inventory ordering must consume the advertiser's Tailscale-filtered addresses"
    );
    (candidates, interfaces)
}

#[tokio::test]
async fn request_snapshot_uses_published_addresses_without_enumeration() {
    let (root, shared, runtime) = test_runtime("devices-read-no-enumeration");
    let (mut candidates, interfaces) = candidates_with_virtual_interfaces();
    cache_inventory_lan_addrs(&mut candidates, Some("en0"), &interfaces);
    let expected = candidates.devices_read_lan_addrs();
    let (updates, receiver) = watch::channel(candidates);
    INTERFACE_ENUMERATION_FORBIDDEN.set(true);
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INTERFACE_ENUMERATION_FORBIDDEN.set(false);
        }
    }
    let _reset = Reset;
    let addresses = crate::devices_read::lan_addrs_from_candidates(&receiver);
    // A reply owns its copy, so a publisher can replace the snapshot before
    // store-backed inventory work starts.
    updates.send_replace(CandidateSet::empty());
    let reply = crate::devices_read::handle_value(
        Some(&runtime),
        Some(&subc_protocol::Principal::Direct),
        &serde_json::json!({"method": crate::DEVICES_READ_OPERATION, "params": {}}),
        None,
        Some(addresses),
    )
    .await;
    let subc_client_rs::HandlerOutcome::Response(bytes) = reply else {
        panic!("device inventory must return a reply: {reply:?}");
    };
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(reply["self"]["lan_addrs"], serde_json::json!(expected));
    shared.shutdown.cancel();
    drop((runtime, shared));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn route_only_changes_refresh_inventory_without_republishing_candidates() {
    let (root, shared, _) = test_runtime("devices-read-route-change");
    let (mut candidates, interfaces) = candidates_with_virtual_interfaces();
    cache_inventory_lan_addrs(&mut candidates, Some("en0"), &interfaces);
    let (updates, mut receiver) = watch::channel(CandidateSet::empty());
    let mut state = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();
    let mut failures = 0;
    for default in [Some("en0"), Some("vnic1"), None] {
        cache_inventory_lan_addrs(&mut candidates, default, &interfaces);
        refresh_local_candidates_with(
            &shared,
            &mut state,
            CandidatePublicationMode::Settle,
            true,
            shared.keypair.public(),
            &mut mdns,
            &updates,
            &mut failures,
            || Ok(candidates.clone()),
        );
        assert_eq!(
            crate::devices_read::lan_addrs_from_candidates(&receiver),
            candidates.devices_read_lan_addrs(),
            "route-only changes must reach the published inventory snapshot"
        );
        if default == Some("en0") {
            assert!(receiver.has_changed().unwrap());
            receiver.borrow_and_update();
        } else {
            assert!(
                !receiver.has_changed().unwrap(),
                "route-only changes must not notify cloud publication"
            );
        }
    }
    assert_eq!(mdns.advertisements.len(), 1);
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).unwrap();
}
