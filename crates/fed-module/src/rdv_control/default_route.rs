//! OS route-table preference for the local device inventory only.

use super::InterfaceRecord;

#[cfg(windows)]
const ROUTE_DESTINATIONS: [std::net::IpAddr; 2] = [
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    std::net::IpAddr::V6(std::net::Ipv6Addr::new(
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
    )),
];

pub(super) fn interface_name(interfaces: &[InterfaceRecord]) -> Option<String> {
    read_interface_name(interfaces).ok().flatten()
}

#[cfg(target_os = "macos")]
fn read_interface_name(_interfaces: &[InterfaceRecord]) -> Result<Option<String>, String> {
    let output = super::system_tool_command("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err("default route lookup failed".into());
    }
    Ok(parse_route_interface(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

#[cfg(any(target_os = "macos", test))]
fn parse_route_interface(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let (key, value) = line.trim().split_once(':')?;
        let value = value.trim();
        (key == "interface" && !value.is_empty()).then(|| value.to_owned())
    })
}

#[cfg(target_os = "linux")]
fn read_interface_name(interfaces: &[InterfaceRecord]) -> Result<Option<String>, String> {
    use netlink_packet_core::{
        NetlinkMessage, NetlinkPayload, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST,
    };
    use netlink_packet_route::{RouteMessage, RtnlMessage};
    use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr as NetlinkAddr};
    use std::time::{Duration, Instant};

    let mut socket = Socket::new(NETLINK_ROUTE).map_err(|e| e.to_string())?;
    socket.bind_auto().map_err(|e| e.to_string())?;
    socket
        .connect(&NetlinkAddr::new(0, 0))
        .map_err(|e| e.to_string())?;
    socket2::SockRef::from(&socket)
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let mut request = NetlinkMessage::from(RtnlMessage::GetRoute(RouteMessage::default()));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.sequence_number = 1;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    if socket.send(&bytes, 0).map_err(|e| e.to_string())? != bytes.len() {
        return Err("short netlink route request".into());
    }

    let mut best = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buffer = vec![0; 64 * 1024];
    for _ in 0..1024 {
        if Instant::now() >= deadline {
            break;
        }
        let (length, sender) = socket
            .recv_from(&mut &mut buffer[..], 0)
            .map_err(|e| e.to_string())?;
        if sender.port_number() != 0 || length == 0 || length >= buffer.len() {
            return Err("invalid or truncated netlink route datagram".into());
        }
        let mut offset = 0;
        while offset < length {
            let message = NetlinkMessage::<RtnlMessage>::deserialize(&buffer[offset..length])
                .map_err(|e| e.to_string())?;
            let size = message.header.length as usize;
            if size < 16
                || size > length - offset
                || message.header.sequence_number != 1
                || message.header.flags & NLM_F_DUMP_INTR != 0
            {
                return Err("invalid or interrupted netlink route dump".into());
            }
            offset += (size + 3) & !3;
            match message.payload {
                NetlinkPayload::Done(done) => {
                    if done.code != 0 {
                        return Err(format!("netlink route dump error: {}", done.code));
                    }
                    return Ok(best.and_then(|(_, _, index)| {
                        interfaces
                            .iter()
                            .find(|i| i.index == index)
                            .map(|i| i.name.clone())
                    }));
                }
                NetlinkPayload::Error(error) => return Err(format!("netlink error: {error:?}")),
                NetlinkPayload::InnerMessage(RtnlMessage::NewRoute(route)) => {
                    if let Some(candidate) = default_route(&route) {
                        if best.is_none_or(|current| candidate < current) {
                            best = Some(candidate);
                        }
                    }
                }
                _ => return Err("unexpected netlink route dump message".into()),
            }
        }
    }
    Err("incomplete netlink route dump".into())
}

#[cfg(target_os = "linux")]
fn default_route(route: &netlink_packet_route::RouteMessage) -> Option<(bool, u32, u32)> {
    use netlink_packet_route::{route::nlas::Nla, AF_INET, AF_INET6, RTN_UNICAST, RT_TABLE_MAIN};

    let header = &route.header;
    if ![AF_INET as u8, AF_INET6 as u8].contains(&header.address_family)
        || header.destination_prefix_length != 0
        || header.source_prefix_length != 0
        || header.kind != RTN_UNICAST
    {
        return None;
    }
    let mut table = u32::from(header.table);
    let mut metric = 0;
    let mut interface = None;
    for attribute in &route.nlas {
        match attribute {
            Nla::Table(value) => table = *value,
            Nla::Priority(value) => metric = *value,
            Nla::Oif(index) => interface = Some(*index),
            _ => {}
        }
    }
    // Match `route get default`'s IPv4 preference, falling back to IPv6 on
    // IPv6-only hosts. Within each family the OS route metric wins.
    (table == u32::from(RT_TABLE_MAIN)).then_some((
        header.address_family != AF_INET as u8,
        metric,
        interface?,
    ))
}

#[cfg(windows)]
fn read_interface_name(interfaces: &[InterfaceRecord]) -> Result<Option<String>, String> {
    Ok(ROUTE_DESTINATIONS.into_iter().find_map(|destination| {
        let route = winnet::best_interface(destination).ok()?;
        windows_interface_name(interfaces, route, |index| {
            winnet::interface_luid(index).ok()
        })
    }))
}

#[cfg(windows)]
fn windows_interface_name(
    interfaces: &[InterfaceRecord],
    route: winnet::InterfaceIdentity,
    interface_luid: impl Fn(u32) -> Option<u64>,
) -> Option<String> {
    interfaces.iter().find_map(|interface| {
        // The adapter list supplies the IPv4 index and the adapter GUID.
        // An IPv6-only adapter may have no IPv4 index for `interface_luid` to convert.
        let same_guid = route.adapter_guid.is_some_and(|guid| {
            uuid::Uuid::try_parse(&interface.name).is_ok_and(|id| id.as_u128() == guid)
        });
        (same_guid || (interface.index != 0 && interface_luid(interface.index) == Some(route.luid)))
            .then(|| interface.name.clone())
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn read_interface_name(_interfaces: &[InterfaceRecord]) -> Result<Option<String>, String> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_route_output_requires_an_interface_line() {
        assert_eq!(
            parse_route_interface(
                "   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n"
            ),
            Some("en0".into())
        );
        assert_eq!(parse_route_interface("gateway: 192.168.1.1\n"), None);
        assert_eq!(parse_route_interface("interface: \n"), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_default_route_matches_adapter_identity_not_address_or_index_order() {
        let name = "{10B29DBB-CC8C-4D47-91F6-D59CF01B142F}";
        let adapters = [("other", 8), (name, 0)].map(|(name, index)| InterfaceRecord {
            name: name.into(),
            index,
            addresses: Vec::new(),
            ipv4_subnets: Vec::new(),
            ipv6_subnets: Vec::new(),
            deprecated_addresses: Default::default(),
            temporary_addresses: Default::default(),
        });
        let guid = uuid::Uuid::parse_str(name).unwrap().as_u128();
        assert_eq!(
            windows_interface_name(
                &adapters,
                winnet::InterfaceIdentity {
                    luid: 9,
                    adapter_guid: Some(guid)
                },
                |_| Some(8),
            )
            .as_deref(),
            Some(name),
            "the adapter with no IPv4 index still has a stable GUID"
        );
        assert_eq!(
            windows_interface_name(
                &adapters,
                winnet::InterfaceIdentity {
                    luid: 8,
                    adapter_guid: None
                },
                |index| Some(u64::from(index)),
            )
            .as_deref(),
            Some("other")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_default_routes_use_prefix_table_and_metric_not_address_ranges() {
        use netlink_packet_route::{
            route::nlas::Nla, RouteMessage, AF_INET, RTN_UNICAST, RT_TABLE_MAIN,
        };
        let mut route = RouteMessage::default();
        route.header.address_family = AF_INET as u8;
        route.header.table = RT_TABLE_MAIN;
        route.header.kind = RTN_UNICAST;
        route.nlas = vec![Nla::Oif(7), Nla::Priority(100)];
        assert_eq!(default_route(&route), Some((false, 100, 7)));
        route.header.destination_prefix_length = 24;
        assert_eq!(default_route(&route), None);
        route.header.destination_prefix_length = 0;
        route.nlas.push(Nla::Table(123));
        assert_eq!(default_route(&route), None);
        route.nlas = vec![Nla::Priority(100)];
        assert_eq!(default_route(&route), None);
    }
}
