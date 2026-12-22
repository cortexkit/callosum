use std::{
    io::ErrorKind,
    sync::{Arc, Mutex},
};

use fed_core::rdv::LanCandidate;

use super::super::{test_log, InterfaceRecord};
use super::*;

/// The check over an answer the test sets and a record of every send.
struct Rig {
    refusal: LocalNetworkRefusal,
    start: Instant,
    answer: Arc<Mutex<LocalSend>>,
    sent_from: Arc<Mutex<Vec<Ipv4Addr>>>,
    in_use: bool,
    candidates: CandidateSet,
    interfaces: Option<InterfaceTable>,
}

impl Rig {
    fn new(answer: LocalSend) -> Self {
        let answer = Arc::new(Mutex::new(answer));
        let sent_from = Arc::new(Mutex::new(Vec::new()));
        let sender = LocalSender {
            on_network_hardware,
            send: Box::new({
                let (answer, sent_from) = (Arc::clone(&answer), Arc::clone(&sent_from));
                move |address| {
                    sent_from.lock().unwrap().push(address);
                    *answer.lock().unwrap()
                }
            }),
        };
        Self {
            refusal: LocalNetworkRefusal::new(Some(sender)),
            start: Instant::now(),
            answer,
            sent_from,
            in_use: true,
            candidates: candidates(&["192.168.1.44:7841"]),
            interfaces: Some(interfaces(&[("en0", "192.168.1.44")])),
        }
    }

    /// Refreshes at `second` after the start with `answer`, and returns
    /// whether a refusal counts.
    fn at(&mut self, second: u64, answer: LocalSend) -> bool {
        *self.answer.lock().unwrap() = answer;
        self.refusal.refresh_with(
            self.start + Duration::from_secs(second),
            self.in_use,
            std::iter::once(&self.candidates),
            self.interfaces.as_ref(),
        )
    }

    fn sends(&self) -> usize {
        self.sent_from.lock().unwrap().len()
    }
}

fn candidates(lan: &[&str]) -> CandidateSet {
    CandidateSet {
        lan_candidates: lan
            .iter()
            .map(|addr| LanCandidate {
                addr: (*addr).to_owned(),
            })
            .collect(),
        ..CandidateSet::empty()
    }
}

fn interfaces(rows: &[(&str, &str)]) -> InterfaceTable {
    InterfaceTable {
        default_interface: String::new(),
        interfaces: rows
            .iter()
            .map(|(name, address)| InterfaceRecord {
                name: (*name).to_owned(),
                index: 1,
                addresses: vec![address.parse().unwrap()],
                ipv4_subnets: Vec::new(),
                ipv6_subnets: Vec::new(),
                deprecated_addresses: Default::default(),
                temporary_addresses: Default::default(),
            })
            .collect(),
    }
}

use LocalSend::{Refused, Unclear, Worked};

#[test]
fn a_refusal_counts_after_one_minute() {
    let mut rig = Rig::new(Refused);
    for second in [0, 30, 59] {
        assert!(!rig.at(second, Refused), "after {second} seconds");
    }
    assert!(rig.at(60, Refused));
    assert!(rig.at(90, Refused));
    assert_eq!(rig.sends(), 5, "every refresh looks while it is refused");
}

#[test]
fn an_unclear_send_starts_the_minute_over() {
    let mut rig = Rig::new(Refused);
    assert!(!rig.at(0, Refused));
    assert!(!rig.at(30, Unclear));
    for second in [60, 90, 119] {
        assert!(!rig.at(second, Refused), "after {second} seconds");
    }
    assert!(rig.at(120, Refused));
    // The answer can't be told any more, so the device list says nothing.
    assert!(!rig.at(150, Unclear));
    assert!(!rig.at(180, Refused));
}

#[test]
fn a_send_that_works_clears_it_and_stands_for_ten_minutes() {
    let mut rig = Rig::new(Refused);
    rig.at(0, Refused);
    assert!(rig.at(60, Refused));
    assert!(!rig.at(90, Worked));
    assert_eq!(rig.sends(), 3);
    for second in [120, 300, 689] {
        assert!(!rig.at(second, Refused));
        assert_eq!(rig.sends(), 3, "sent again after {second} seconds");
    }
    assert!(!rig.at(690, Refused));
    assert_eq!(rig.sends(), 4);
    assert!(!rig.at(749, Refused));
    assert!(rig.at(750, Refused));
}

#[test]
fn nothing_is_sent_without_a_use_or_a_lan_address() {
    let mut rig = Rig::new(Refused);
    rig.in_use = false;
    rig.at(0, Refused);
    rig.in_use = true;
    rig.interfaces = None;
    rig.at(30, Refused);
    // A LAN address must be private, and on Wi-Fi or Ethernet.
    for (second, name, address) in [
        (60, "utun4", "10.8.0.2"),
        (90, "bridge100", "192.168.64.1"),
        (120, "en", "192.168.1.44"),
        (150, "en0", "100.64.1.2"),
        (180, "en0", "fd12::1"),
        (210, "lo0", "127.0.0.1"),
    ] {
        let socket = SocketAddr::new(address.parse().unwrap(), 7841).to_string();
        rig.candidates = candidates(&[&socket]);
        rig.interfaces = Some(interfaces(&[(name, address)]));
        assert!(!rig.at(second, Refused), "{address} on {name}");
    }
    rig.candidates = candidates(&[]);
    rig.at(240, Refused);
    assert_eq!(*rig.sent_from.lock().unwrap(), Vec::<Ipv4Addr>::new());

    rig.candidates = candidates(&["10.8.0.2:7841", "192.168.1.44:7841"]);
    rig.interfaces = Some(interfaces(&[
        ("utun4", "10.8.0.2"),
        ("en7", "192.168.1.44"),
    ]));
    rig.at(270, Refused);
    assert_eq!(
        *rig.sent_from.lock().unwrap(),
        [Ipv4Addr::new(192, 168, 1, 44)]
    );
}

#[test]
fn a_refusal_ends_when_the_local_network_is_no_longer_in_use() {
    let mut rig = Rig::new(Refused);
    rig.at(0, Refused);
    assert!(rig.at(60, Refused));
    rig.in_use = false;
    assert!(!rig.at(90, Refused));
    assert_eq!(rig.sends(), 2);
    rig.in_use = true;
    assert!(!rig.at(120, Refused), "the minute starts over");
}

#[test]
fn it_logs_one_info_line_when_it_starts_and_one_when_it_clears() {
    let (_guard, records) = test_log::scoped_test_logger();
    let mut rig = Rig::new(Refused);
    for second in [0, 30, 60, 90, 120] {
        rig.at(second, Refused);
    }
    for second in [150, 180] {
        rig.at(second, Worked);
    }
    let records = records.lock().unwrap();
    assert_eq!(records.len(), 2, "{records:?}");
    assert!(records
        .iter()
        .all(|record| record.level == tracing::Level::INFO));
    assert!(records[0]
        .message
        .starts_with("macOS refuses ck-callosum the local network"));
    assert!(records[1].message.ends_with("a send worked"));
}

#[test]
fn only_no_route_to_host_is_a_refusal() {
    assert_eq!(LocalSend::from(Ok(())), Worked);
    assert_eq!(
        LocalSend::from(Err(ErrorKind::HostUnreachable.into())),
        Refused
    );
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::NetworkUnreachable,
        ErrorKind::NetworkDown,
        ErrorKind::AddrNotAvailable,
        ErrorKind::WouldBlock,
    ] {
        assert_eq!(LocalSend::from(Err(kind.into())), Unclear, "{kind:?}");
    }
}

#[test]
fn only_macos_has_a_native_sender() {
    assert_eq!(LocalSender::native().is_some(), cfg!(target_os = "macos"));
    let mut elsewhere = LocalNetworkRefusal::new(None);
    let lan = candidates(&["192.168.1.44:7841"]);
    let table = interfaces(&[("en0", "192.168.1.44")]);
    let start = Instant::now();
    for second in [0, 60, 120] {
        let now = start + Duration::from_secs(second);
        assert!(!elsewhere.refresh_with(now, true, std::iter::once(&lan), Some(&table)));
    }
}

/// The real socket. Which of the two clear answers comes depends on whether
/// macOS allows the program that runs the tests.
#[cfg(target_os = "macos")]
#[test]
fn a_real_send_gives_a_clear_answer_and_a_foreign_address_does_not() {
    let foreign = Ipv4Addr::new(192, 0, 2, 1);
    assert_eq!(
        send_empty_query(foreign).unwrap_err().kind(),
        ErrorKind::AddrNotAvailable
    );
    let table = super::super::enumerate_interface_table().unwrap();
    let own = table
        .interfaces
        .iter()
        .flat_map(|interface| &interface.addresses)
        .find_map(|address| match address {
            IpAddr::V4(ip) if ip.is_private() && on_network_hardware(&table, *ip) => Some(*ip),
            _ => None,
        });
    let Some(own) = own else {
        eprintln!("this computer has no private Wi-Fi or Ethernet address to send from");
        return;
    };
    let sent = send_empty_query(own);
    eprintln!("a send from Wi-Fi or Ethernet gave {sent:?}");
    assert_ne!(LocalSend::from(sent), Unclear);
}
