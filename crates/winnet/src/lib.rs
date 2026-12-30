//! Safe wrappers around Windows address metadata and IPv4 interface binding.

#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::{
    collections::HashMap,
    io,
    mem::{size_of, MaybeUninit},
    net::{IpAddr, Ipv6Addr},
    os::windows::io::AsRawSocket,
    ptr::{self, NonNull},
};

use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid, FreeMibTable,
            GetBestInterfaceEx, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW,
            MIB_UNICASTIPADDRESS_TABLE,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        setsockopt, IpDadStateDeprecated as DAD_DEPRECATED, IpDadStateDuplicate as DAD_DUPLICATE,
        IpDadStateInvalid as DAD_INVALID, IpDadStatePreferred as DAD_PREFERRED,
        IpDadStateTentative as DAD_TENTATIVE, IpSuffixOriginDhcp as SUFFIX_DHCP,
        IpSuffixOriginLinkLayerAddress as SUFFIX_LINK_LAYER, IpSuffixOriginManual as SUFFIX_MANUAL,
        IpSuffixOriginRandom as SUFFIX_RANDOM, IpSuffixOriginWellKnown as SUFFIX_WELL_KNOWN,
        WSAGetLastError, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, IPPROTO_IP,
        IP_UNICAST_IF, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ERROR, SOL_SOCKET,
        SO_REUSEADDR,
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

pub struct InterfaceIdentity {
    pub luid: u64,
    pub adapter_guid: Option<u128>,
}

fn index_to_luid(index: u32) -> io::Result<NET_LUID_LH> {
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `luid` is valid writable storage for the API's out parameter.
    let status = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(luid)
}

pub fn interface_luid(index: u32) -> io::Result<u64> {
    let luid = index_to_luid(index)?;
    // SAFETY: the successful call initialized the integer LUID.
    Ok(unsafe { luid.Value })
}

/// Ask the Windows routing table which adapter it would use, without sending a packet.
pub fn best_interface(destination: IpAddr) -> io::Result<InterfaceIdentity> {
    let destination = match destination {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    };
    let mut index = 0;
    // SAFETY: `destination` contains the complete address selected by its
    // family prefix, and `index` is writable for the duration of the call.
    let status = unsafe { GetBestInterfaceEx(ptr::from_ref(&destination).cast(), &mut index) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let luid = index_to_luid(index)?;
    let mut guid = MaybeUninit::uninit();
    // SAFETY: `luid` names the route's adapter and `guid` has space for the result.
    let status = unsafe { ConvertInterfaceLuidToGuid(&luid, guid.as_mut_ptr()) };
    let adapter_guid = (status == 0).then(|| {
        // SAFETY: IP Helper initialized the GUID on success.
        let guid = unsafe { guid.assume_init() };
        (u128::from(guid.data1) << 96)
            | (u128::from(guid.data2) << 80)
            | (u128::from(guid.data3) << 64)
            | u128::from(u64::from_be_bytes(guid.data4))
    });
    // SAFETY: the interface-index conversion succeeded and initialized the LUID.
    Ok(InterfaceIdentity {
        luid: unsafe { luid.Value },
        adapter_guid,
    })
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
        .filter_map(|index| interface_luid(index).ok().map(|luid| (index, luid)))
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

/// Prevent another Winsock socket from taking the address with `SO_REUSEADDR`.
/// Set this on a fresh socket before binding it.
pub fn set_exclusive_address_use(socket: &impl AsRawSocket) -> io::Result<()> {
    // Winsock defines SO_EXCLUSIVEADDRUSE as the complement of SO_REUSEADDR.
    let enabled = 1_i32;
    // SAFETY: the borrowed socket stays alive and the pointer refers to exactly
    // four initialized bytes for the duration of this synchronous call.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            SOL_SOCKET,
            !SO_REUSEADDR,
            ptr::from_ref(&enabled).cast(),
            size_of::<i32>() as i32,
        )
    };
    if status == SOCKET_ERROR {
        // SAFETY: read Winsock's thread-local result immediately after failure.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

/// Turn on ANSI escape processing for the console attached to stdout, so
/// coloured terminal output renders instead of printing raw escape bytes.
/// The classic console starts with this off; the call is a no-op where it
/// is already on. It fails when stdout is redirected, which tells the
/// caller to fall back to plain output.
pub fn enable_virtual_terminal_processing() -> io::Result<()> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_OUTPUT_HANDLE,
    };
    // SAFETY: `GetStdHandle` takes no pointers and leaves nothing to free;
    // the handle is only used for the two console-mode calls below.
    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::other("stdout is not a Windows console"));
    }
    let mut mode = 0;
    // SAFETY: `mode` is writable stack storage for the duration of the call.
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
        return Ok(());
    }
    // SAFETY: `handle` came from `GetStdHandle` and `mode` came from
    // `GetConsoleMode` on that same handle, with one flag added.
    if unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_ip_helper_routes_ipv6_loopback_by_interface_identity() {
        let best = best_interface(Ipv6Addr::LOCALHOST.into()).expect("loopback route");
        let snapshot = ipv6_snapshot([]).expect("read the native unicast address table");
        assert!(snapshot
            .addresses
            .iter()
            .any(|row| { row.address == Ipv6Addr::LOCALHOST && row.interface_luid == best.luid }));
    }

    #[test]
    fn windows_exclusive_loopback_bind_rejects_reuse_until_closed() {
        use std::{
            net::{Ipv4Addr, TcpListener},
            os::windows::io::{FromRawSocket, OwnedSocket},
        };
        use windows_sys::Win32::Networking::WinSock::{
            bind, socket, INVALID_SOCKET, IPPROTO_TCP, SOCK_STREAM,
        };

        fn tcp_socket() -> OwnedSocket {
            // SAFETY: this test initializes Winsock through TcpListener before creating sockets.
            let raw = unsafe { socket(i32::from(AF_INET), SOCK_STREAM, IPPROTO_TCP) };
            assert_ne!(raw, INVALID_SOCKET);
            // SAFETY: the successful call returned a fresh socket; this guard owns its only handle.
            unsafe { OwnedSocket::from_raw_socket(raw as _) }
        }

        fn bind_loopback(socket: &OwnedSocket, port: u16) -> i32 {
            let local = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: port.to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            // SAFETY: the address is an initialized sockaddr_in of the stated size;
            // the borrowed socket remains open for the duration of bind.
            unsafe {
                bind(
                    socket.as_raw_socket() as usize,
                    ptr::from_ref(&local).cast(),
                    size_of::<SOCKADDR_IN>() as i32,
                )
            }
        }

        let _winsock = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let exclusive = tcp_socket();
        set_exclusive_address_use(&exclusive).unwrap();
        assert_eq!(bind_loopback(&exclusive, 0), 0);
        let listener = TcpListener::from(exclusive);
        let port = listener.local_addr().unwrap().port();
        let reuse = tcp_socket();
        let enabled = 1_i32;
        // SAFETY: the live socket and pointer to four initialized bytes remain valid for the call.
        let result = unsafe {
            setsockopt(
                reuse.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_REUSEADDR,
                ptr::from_ref(&enabled).cast(),
                size_of::<i32>() as i32,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(bind_loopback(&reuse, port), SOCKET_ERROR);
        drop(listener);
        assert_eq!(bind_loopback(&reuse, port), 0);
        drop(reuse);
        assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
    }
}
