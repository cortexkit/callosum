use super::super::*;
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
    let addresses = vec![
        "10.211.55.2:7841".to_owned(),
        "10.37.129.2:7841".to_owned(),
        "100.80.1.1:7841".to_owned(),
        "192.168.1.33:7841".to_owned(),
        "192.168.1.34:7841".to_owned(),
    ];
    let interfaces = [interface("en0", &["192.168.1.33", "192.168.1.34"])];

    let prioritized = prioritize_default_route_addresses(addresses, "en0", &interfaces);

    assert_eq!(
        prioritized,
        [
            "192.168.1.33:7841",
            "192.168.1.34:7841",
            "10.211.55.2:7841",
            "10.37.129.2:7841",
            "100.80.1.1:7841",
        ],
        "default-route interface addresses must appear first"
    );
}

#[test]
fn missing_default_route_preserves_lan_address_order() {
    let addresses = vec![
        "10.211.55.2:7841".to_owned(),
        "10.37.129.2:7841".to_owned(),
        "100.80.1.1:7841".to_owned(),
        "192.168.1.33:7841".to_owned(),
    ];
    let original = addresses.clone();
    let interfaces = [interface("en0", &["192.168.1.33"])];

    assert_eq!(
        prioritize_default_route_addresses(addresses, "", &interfaces),
        original
    );
}
