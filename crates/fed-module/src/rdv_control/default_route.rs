//! OS route-table preference for the local device inventory only.

use super::InterfaceRecord;

// Representative nonlocal destinations. The Windows and Linux routing APIs consult
// routing state for these addresses without opening a connection.
#[cfg(any(windows, target_os = "linux"))]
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
    Ok(ROUTE_DESTINATIONS.into_iter().find_map(|destination| {
        let index = linux_route_index(destination).ok().flatten()?;
        interfaces
            .iter()
            .find(|i| i.index == index)
            .map(|i| i.name.clone())
    }))
}

#[cfg(target_os = "linux")]
fn linux_route_request(destination: std::net::IpAddr) -> Vec<u8> {
    use netlink_packet_core::{NetlinkMessage, NLM_F_REQUEST};
    use netlink_packet_route::{route::nlas::Nla, RouteMessage, RtnlMessage, AF_INET, AF_INET6};

    let (family, address) = match destination {
        std::net::IpAddr::V4(ip) => (AF_INET, ip.octets().to_vec()),
        std::net::IpAddr::V6(ip) => (AF_INET6, ip.octets().to_vec()),
    };
    let mut route = RouteMessage::default();
    route.header.address_family = family as u8;
    route.header.destination_prefix_length = (8 * address.len()) as u8;
    route.nlas.push(Nla::Destination(address));
    let mut request = NetlinkMessage::from(RtnlMessage::GetRoute(route));
    request.header.flags = NLM_F_REQUEST;
    request.header.sequence_number = 1;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    bytes
}

#[cfg(target_os = "linux")]
fn linux_route_index(destination: std::net::IpAddr) -> Result<Option<u32>, String> {
    use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr as NetlinkAddr};

    let mut socket = Socket::new(NETLINK_ROUTE).map_err(|error| error.to_string())?;
    socket.bind_auto().map_err(|error| error.to_string())?;
    socket
        .connect(&NetlinkAddr::new(0, 0))
        .map_err(|error| error.to_string())?;
    socket2::SockRef::from(&socket)
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .map_err(|error| error.to_string())?;
    let request = linux_route_request(destination);
    if socket
        .send(&request, 0)
        .map_err(|error| error.to_string())?
        != request.len()
    {
        return Err("short netlink route request".into());
    }
    let mut buffer = [0; 8192];
    let (length, sender) = socket
        .recv_from(&mut &mut buffer[..], 0)
        .map_err(|error| error.to_string())?;
    if sender.port_number() != 0 || length == 0 || length >= buffer.len() {
        return Err("invalid or truncated netlink route datagram".into());
    }
    linux_route_reply(&buffer[..length])
}

#[cfg(target_os = "linux")]
fn linux_route_reply(bytes: &[u8]) -> Result<Option<u32>, String> {
    use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::{route::nlas::Nla, RtnlMessage, RTN_UNICAST};

    let message =
        NetlinkMessage::<RtnlMessage>::deserialize(bytes).map_err(|error| error.to_string())?;
    if message.header.sequence_number != 1 {
        return Err("unexpected netlink route sequence".into());
    }
    match message.payload {
        NetlinkPayload::InnerMessage(RtnlMessage::NewRoute(route))
            if route.header.kind == RTN_UNICAST =>
        {
            Ok(route
                .nlas
                .into_iter()
                .find_map(|attribute| match attribute {
                    Nla::Oif(index) if index != 0 => Some(index),
                    _ => None,
                }))
        }
        NetlinkPayload::InnerMessage(RtnlMessage::NewRoute(_)) => Ok(None),
        NetlinkPayload::Error(error) => Err(format!("netlink route lookup failed: {error:?}")),
        _ => Err("unexpected netlink route response".into()),
    }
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
    fn linux_default_route_queries_the_kernel_and_accepts_a_policy_table_reply() {
        use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_REQUEST};
        use netlink_packet_route::{
            route::nlas::Nla, RouteMessage, RtnlMessage, AF_INET, AF_INET6, RTN_UNICAST,
        };

        for (destination, family, prefix) in [
            (ROUTE_DESTINATIONS[0], AF_INET, 32),
            (ROUTE_DESTINATIONS[1], AF_INET6, 128),
        ] {
            let request = linux_route_request(destination);
            let message = NetlinkMessage::<RtnlMessage>::deserialize(&request).unwrap();
            assert_eq!(
                message.header.flags, NLM_F_REQUEST,
                "route get is not a dump"
            );
            let NetlinkPayload::InnerMessage(RtnlMessage::GetRoute(route)) = message.payload else {
                panic!("expected a route lookup request");
            };
            assert_eq!(route.header.address_family, family as u8);
            assert_eq!(route.header.destination_prefix_length, prefix);
            assert_eq!(
                route.nlas,
                vec![Nla::Destination(match destination {
                    std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                    std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
                })]
            );
        }

        let mut route = RouteMessage::default();
        route.header.address_family = AF_INET as u8;
        route.header.destination_prefix_length = 32;
        route.header.kind = RTN_UNICAST;
        route.nlas = vec![Nla::Oif(7), Nla::Table(123)];
        let mut reply = NetlinkMessage::from(RtnlMessage::NewRoute(route));
        reply.header.sequence_number = 1;
        reply.finalize();
        let mut bytes = vec![0; reply.buffer_len()];
        reply.serialize(&mut bytes);
        assert_eq!(linux_route_reply(&bytes), Ok(Some(7)));
    }
}
