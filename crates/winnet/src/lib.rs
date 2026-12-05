//! Safe wrappers around Windows address metadata and IPv4 interface binding.

#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::{
    collections::HashMap,
    io,
    mem::size_of,
    net::Ipv6Addr,
    os::windows::io::AsRawSocket,
    ptr::{self, NonNull},
};

use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceIndexToLuid, FreeMibTable, GetUnicastIpAddressTable,
            MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        setsockopt, IpDadStateDeprecated as DAD_DEPRECATED, IpDadStateDuplicate as DAD_DUPLICATE,
        IpDadStateInvalid as DAD_INVALID, IpDadStatePreferred as DAD_PREFERRED,
        IpDadStateTentative as DAD_TENTATIVE, IpSuffixOriginDhcp as SUFFIX_DHCP,
        IpSuffixOriginLinkLayerAddress as SUFFIX_LINK_LAYER, IpSuffixOriginManual as SUFFIX_MANUAL,
        IpSuffixOriginRandom as SUFFIX_RANDOM, IpSuffixOriginWellKnown as SUFFIX_WELL_KNOWN,
        WSAGetLastError, AF_INET6, IPPROTO_IP, IP_UNICAST_IF, SOCKET_ERROR,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DadState {
    Invalid,
    Tentative,
    Duplicate,
    Deprecated,
    Preferred,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuffixOrigin {
    Manual,
    WellKnown,
    Dhcp,
    LinkLayerAddress,
    Random,
    Unknown,
}

pub struct Ipv6Address {
    pub address: Ipv6Addr,
    pub interface_luid: u64,
    pub dad_state: DadState,
    pub suffix_origin: SuffixOrigin,
    pub preferred_lifetime: u32,
}

pub struct Ipv6Snapshot {
    pub addresses: Vec<Ipv6Address>,
    pub interface_luids: HashMap<u32, u64>,
}

struct AddressTable(NonNull<MIB_UNICASTIPADDRESS_TABLE>);

impl Drop for AddressTable {
    fn drop(&mut self) {
        // SAFETY: IP Helper allocated this table on successful acquisition;
        // this owner is the only one that frees it.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

/// Copy the IPv6 unicast metadata and resolve the caller's interface indices
/// to LUIDs, which identify adapters across IPv4 and IPv6.
pub fn ipv6_snapshot(interface_indices: impl IntoIterator<Item = u32>) -> io::Result<Ipv6Snapshot> {
    let mut table = ptr::null_mut();
    // SAFETY: `table` is a valid out parameter; after success its buffer is
    // owned by `AddressTable` and read only until that owner drops it.
    let status = unsafe { GetUnicastIpAddressTable(AF_INET6, &mut table) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let table = AddressTable(
        NonNull::new(table).ok_or_else(|| io::Error::other("empty IP Helper table pointer"))?,
    );
    let ptr = table.0.as_ptr();
    // SAFETY: `ptr` is the live table header returned by IP Helper.
    let len = unsafe { (*ptr).NumEntries } as usize;
    if len > isize::MAX as usize / size_of::<MIB_UNICASTIPADDRESS_ROW>() {
        return Err(io::Error::other("IP Helper table is too large"));
    }
    // SAFETY: IP Helper returns `NumEntries` initialized rows following the
    // header. Use the typed Table member for row alignment and keep the slice
    // within the lifetime of the owning `AddressTable`.
    let rows = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*ptr).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            len,
        )
    };
    let addresses = rows.iter().filter_map(copy_ipv6_row).collect();
    let interface_luids = interface_indices
        .into_iter()
        .filter_map(|index| {
            let mut luid = NET_LUID_LH { Value: 0 };
            // SAFETY: `luid` is valid writable storage for the API's out parameter.
            let status = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) };
            if status != 0 {
                return None;
            }
            // SAFETY: on success the API initialized the integer LUID.
            let value = unsafe { luid.Value };
            Some((index, value))
        })
        .collect();
    Ok(Ipv6Snapshot {
        addresses,
        interface_luids,
    })
}

fn copy_ipv6_row(row: &MIB_UNICASTIPADDRESS_ROW) -> Option<Ipv6Address> {
    // SAFETY: the family is the common prefix of both address union variants.
    if unsafe { row.Address.si_family } != AF_INET6 {
        return None;
    }
    // SAFETY: the row's family selected the IPv6 variant. IP Helper supplies
    // the initialized address bytes and interface LUID.
    let (octets, interface_luid) =
        unsafe { (row.Address.Ipv6.sin6_addr.u.Byte, row.InterfaceLuid.Value) };
    let dad_state = match row.DadState {
        DAD_INVALID => DadState::Invalid,
        DAD_TENTATIVE => DadState::Tentative,
        DAD_DUPLICATE => DadState::Duplicate,
        DAD_DEPRECATED => DadState::Deprecated,
        DAD_PREFERRED => DadState::Preferred,
        _ => DadState::Unknown,
    };
    let suffix_origin = match row.SuffixOrigin {
        SUFFIX_MANUAL => SuffixOrigin::Manual,
        SUFFIX_WELL_KNOWN => SuffixOrigin::WellKnown,
        SUFFIX_DHCP => SuffixOrigin::Dhcp,
        SUFFIX_LINK_LAYER => SuffixOrigin::LinkLayerAddress,
        SUFFIX_RANDOM => SuffixOrigin::Random,
        _ => SuffixOrigin::Unknown,
    };
    Some(Ipv6Address {
        address: Ipv6Addr::from(octets),
        interface_luid,
        dad_state,
        suffix_origin,
        preferred_lifetime: row.PreferredLifetime,
    })
}

/// Select the specified adapter for outgoing IPv4 unicast before connecting.
pub fn bind_ipv4_unicast(socket: &impl AsRawSocket, index: u32) -> io::Result<()> {
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv4 interface index is zero",
        ));
    }
    // Winsock takes an IPv4 index in network byte order. Zero would clear the
    // binding rather than pin the socket to an interface.
    let index = index.to_be();
    // SAFETY: the borrowed socket stays alive and the pointer refers to exactly
    // four initialized bytes for the duration of this synchronous call.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_IP,
            IP_UNICAST_IF,
            ptr::from_ref(&index).cast(),
            size_of::<u32>() as i32,
        )
    };
    if status == SOCKET_ERROR {
        // SAFETY: Winsock exposes the calling thread's last error with no
        // memory or initialization requirements after the failed call.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_ip_helper_returns_ipv6_unicast_rows() {
        let snapshot = ipv6_snapshot([]).expect("read the native unicast address table");
        assert!(snapshot
            .addresses
            .iter()
            .any(|row| row.address == Ipv6Addr::LOCALHOST));
    }
}
