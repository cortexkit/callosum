//! Reading a computer's own networks from its operating system.

use fed_core::rdv::PrivateSubnet;
use if_addrs::{IfAddr, Interface};

/// The networks that this computer is in now: those of every interface that is
/// up, except loopback interfaces. Private and public ones are included, sorted
/// and each once, so two results can be compared to see if the computer moved.
/// Pass them to [`direct_addresses`](fed_core::rdv::direct_addresses).
///
/// This is for macOS, Windows and Linux. A phone gets its networks from its
/// system and passes them in.
///
/// It asks the operating system and can block for a moment, so call it with
/// `tokio::task::spawn_blocking` from async code. If the system can't answer,
/// the result is empty and the log says why; then only public addresses are
/// tried.
pub fn own_networks() -> Vec<PrivateSubnet> {
    match if_addrs::get_if_addrs() {
        Ok(interfaces) => networks_of(&interfaces),
        Err(error) => {
            tracing::warn!(target: "fed_client", "couldn't read this computer's networks: {error}");
            Vec::new()
        }
    }
}

/// `interfaces` has one entry for each address, so an interface can come
/// several times.
fn networks_of(interfaces: &[Interface]) -> Vec<PrivateSubnet> {
    // A loopback interface can have other addresses, too. Linux under Windows
    // gives it one from 10.0.0.0/8.
    let on_loopback = |interface: &Interface| {
        interfaces.iter().any(|other| {
            other.is_loopback()
                && (other.name == interface.name
                    || (other.index.is_some() && other.index == interface.index))
        })
    };
    let mut networks: Vec<_> = interfaces
        .iter()
        .filter(|interface| interface.is_oper_up() && !on_loopback(interface))
        .filter_map(|interface| {
            let prefix = prefix_len(&interface.addr)?;
            PrivateSubnet::new(interface.ip(), prefix).ok()
        })
        .collect();
    networks.sort_unstable_by_key(|network| (network.network(), network.prefix_len()));
    networks.dedup();
    networks
}

/// `None` for a mask that describes no network: one with a gap, or an empty
/// one, which would contain every address and also stands for an unreadable one.
fn prefix_len(address: &IfAddr) -> Option<u8> {
    let (prefix, gap) = match address {
        IfAddr::V4(v4) => {
            let mask = u32::from(v4.netmask);
            (v4.prefixlen, mask.leading_ones() != mask.count_ones())
        }
        IfAddr::V6(v6) => {
            let mask = u128::from(v6.netmask);
            (v6.prefixlen, mask.leading_ones() != mask.count_ones())
        }
    };
    // Windows gives the prefix itself, and the mask is only derived from it.
    (prefix != 0 && (cfg!(windows) || !gap)).then_some(prefix)
}

#[cfg(test)]
#[path = "own_networks_tests.rs"]
mod tests;
