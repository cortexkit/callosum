use std::net::{IpAddr, UdpSocket};

use if_addrs::{IfOperStatus, Ifv4Addr, Ifv6Addr};

use super::*;

fn interface(name: &str, address: &str, mask: &str) -> Interface {
    let addr = match (address.parse().unwrap(), mask.parse().unwrap()) {
        (IpAddr::V4(ip), IpAddr::V4(netmask)) => IfAddr::V4(Ifv4Addr {
            ip,
            netmask,
            prefixlen: u32::from(netmask).count_ones() as u8,
            broadcast: None,
        }),
        (IpAddr::V6(ip), IpAddr::V6(netmask)) => IfAddr::V6(Ifv6Addr {
            ip,
            netmask,
            prefixlen: u128::from(netmask).count_ones() as u8,
            broadcast: None,
        }),
        _ => panic!("address and mask of different kinds"),
    };
    Interface {
        name: name.into(),
        addr,
        index: None,
        oper_status: IfOperStatus::Up,
        is_p2p: false,
        #[cfg(windows)]
        adapter_name: name.into(),
    }
}

fn found(interfaces: &[Interface]) -> Vec<String> {
    networks_of(interfaces)
        .iter()
        .map(|network| format!("{}/{}", network.network(), network.prefix_len()))
        .collect()
}

#[test]
fn own_networks_finds_this_machines_networks_and_no_loopback() {
    let networks = own_networks();
    // The system names the address it would send from; nothing is sent. A
    // build sandbox may have only a loopback interface, and then no route.
    let route = UdpSocket::bind("0.0.0.0:0").unwrap();
    if route.connect("192.0.2.1:9").is_ok() {
        let own = route.local_addr().unwrap().ip();
        assert!(
            networks.iter().any(|network| network.contains(own)),
            "{own} isn't in {networks:?}"
        );
        println!(
            "this machine sends from one of its {} networks",
            networks.len()
        );
    }
    for network in networks {
        assert!(!network.network().is_loopback(), "{network:?}");
        assert_ne!(network.prefix_len(), 0, "{network:?}");
    }
}

#[test]
fn own_networks_are_those_of_all_interfaces_that_are_up() {
    let mut down = interface("down", "10.9.0.5", "255.255.0.0");
    down.oper_status = IfOperStatus::Down;
    let mut labelled = interface("lo:0", "10.8.0.1", "255.255.255.255");
    let mut lo = interface("lo", "127.0.0.1", "255.0.0.0");
    (lo.index, labelled.index) = (Some(1), Some(1));
    let networks = found(&[
        lo,
        labelled,
        interface("lo", "10.255.255.254", "255.255.255.255"),
        down,
        interface("wifi", "192.168.1.5", "255.255.255.0"),
        interface("wifi", "192.168.1.6", "255.255.255.0"),
        interface("wifi", "2606:4700::5", "ffff:ffff:ffff:ffff::"),
        interface("cable", "1.1.1.5", "255.255.255.0"),
        // Tailscale: single addresses, on an interface of their own.
        interface("tunnel", "100.70.1.2", "255.255.255.255"),
        interface("tunnel", "fd7a:115c:a1e0::5", "ffff:ffff:ffff::"),
    ]);
    assert_eq!(
        networks,
        [
            "1.1.1.0/24",
            "100.70.1.2/32",
            "192.168.1.0/24",
            "2606:4700::/64",
            "fd7a:115c:a1e0::/48"
        ]
    );
}

#[test]
fn own_networks_leaves_out_an_empty_mask() {
    let networks = found(&[
        interface("a", "192.168.1.5", "0.0.0.0"),
        interface("b", "fd12::5", "::"),
    ]);
    assert!(networks.is_empty(), "{networks:?}");
}

/// Windows reports no masks, only prefix lengths.
#[cfg(not(windows))]
#[test]
fn own_networks_leaves_out_a_mask_with_a_gap() {
    let networks = found(&[
        interface("a", "192.168.1.5", "255.0.255.0"),
        interface("b", "fd12::5", "ffff:0:ffff::"),
    ]);
    assert!(networks.is_empty(), "{networks:?}");
}
