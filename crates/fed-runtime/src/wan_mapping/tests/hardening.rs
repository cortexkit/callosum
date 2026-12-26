//! Regression tests for the WAN mapping lifecycle's failure and cost edges:
//! a probe cancelled by the refresh budget, probe answers that say nothing
//! about reachability, slow or odd routers, machine sleep, and work that must
//! stay off the async workers.

use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

const LAN: [u8; 4] = [192, 168, 3, 4];

fn lan() -> [IpAddr; 1] {
    [ip(LAN)]
}

fn our_addr() -> SocketAddr {
    "192.168.3.4:7841".parse().unwrap()
}

fn foreign_entry() -> ExistingTcpEntry {
    ExistingTcpEntry {
        internal_client: "192.168.3.77".to_string(),
        description: "someone-else".to_string(),
    }
}

#[tokio::test(start_paused = true)]
async fn gateway_check_recovers_a_vanished_mapping_before_renewal() {
    let now = Instant::now();
    let mut mapping = controller(
        FakeIgd {
            router: Some(FakeRouter::listing([])),
            ..FakeIgd::default()
        },
        [Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 8, 8]))],
        now,
    );
    mapping.refresh(now, &lan()).await;
    assert!(mapping.candidate().is_some());

    // Nothing changes when the gateway still lists the owned entry.
    mapping
        .refresh(now + Duration::from_secs(5 * 60), &lan())
        .await;
    assert_eq!(mapping.client.requested.len(), 1);
    assert_eq!(
        mapping.echo.probes.lock().unwrap().len(),
        1,
        "an unchanged gateway must not trigger an outside probe"
    );

    // A restart lost the rule but not the local interface or gateway address.
    scripted_router(&mapping).listed.lock().unwrap().clear();
    mapping
        .refresh(now + Duration::from_secs(10 * 60), &lan())
        .await;
    assert_eq!(
        mapping.client.requested.len(),
        2,
        "lost port was not remapped at the gateway check"
    );
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
}

/// Some routers list our entry with a wrong internal port. The mapping was
/// accepted in spite of that, so the check between renewals must not take it
/// for lost. An entry of another computer at the port still counts as a loss.
#[tokio::test(start_paused = true)]
async fn gateway_check_keeps_a_mapping_listed_with_a_wrong_internal_port() {
    let now = Instant::now();
    let mut router = FakeRouter::listing([]);
    router.reported_internal_port = Some(1);
    let fake = FakeIgd {
        router: Some(router),
        ..FakeIgd::default()
    };
    let mut mapping = controller(fake, [], now);
    refresh_at(&mut mapping, now).await;
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    for minutes in [5, 10, 15] {
        let update = refresh_at(&mut mapping, now + Duration::from_secs(minutes * 60)).await;
        assert_eq!(update, MappingUpdate::UNCHANGED, "after {minutes} minutes");
        assert_eq!(mapping.client.requested.len(), 1);
        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 1);
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    }

    *scripted_router(&mapping).listed.lock().unwrap() =
        vec![listed(7841, "192.168.3.77:7841", IGD_MAPPING_DESCRIPTION)];
    refresh_at(&mut mapping, now + Duration::from_secs(20 * 60)).await;
    assert_eq!(mapping.client.requested.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn gateway_check_reprobes_the_public_address_after_wan_change() {
    let now = Instant::now();
    let fake = FakeIgd {
        external_ips: VecDeque::from([Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 4, 4]))]),
        ..FakeIgd::default()
    };
    let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 4, 4]))], now);
    mapping.refresh(now, &lan()).await;
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    mapping
        .refresh(now + Duration::from_secs(5 * 60), &lan())
        .await;
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.4.4:7841");
    assert_eq!(
        mapping.client.requested.len(),
        1,
        "WAN address change need not replace a held port"
    );
    assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
}

// ---- the shared probe slot ----

/// The refresh budget can cancel a refresh while its probe is in flight. The
/// listener has a single attribution slot, so the cancelled probe must free it:
/// otherwise every later probe is refused and no WAN candidate is ever
/// published again, on this network or any other.
#[tokio::test(start_paused = true)]
async fn refresh_timeout_during_probe_frees_the_probe_slot() {
    let now = Instant::now();
    let mut mapping = controller(FakeIgd::default(), [], now);
    mapping.echo.set_knocks([false]);
    mapping
        .echo
        .probe_delays
        .lock()
        .unwrap()
        .push_back(Duration::from_secs(60));
    mapping.refresh(now, &lan()).await;
    assert!(
        matches!(mapping.state(), MappingState::Lost { .. }),
        "{:?}",
        mapping.state()
    );
    assert!(
        mapping
            .probe_watch
            .arm([7; PROBE_NONCE_BYTES], Instant::now())
            .is_ok(),
        "a cancelled probe must not leave the listener's slot armed"
    );
    refresh_at(&mut mapping, now + Duration::from_secs(3600)).await;
    assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
    assert!(
        mapping.candidate().is_some(),
        "the next refresh must probe again and publish: {:?}",
        mapping.state()
    );
}

#[test]
fn dropping_an_arm_ends_only_its_own_window() {
    let watch = ProbeWatch::default();
    let now = Instant::now();
    let first = watch.arm([1; PROBE_NONCE_BYTES], now).unwrap();
    assert!(watch.arm([2; PROBE_NONCE_BYTES], now).is_err());
    drop(first);
    let second = watch.arm([2; PROBE_NONCE_BYTES], now).unwrap();
    // A stale arm for a different nonce must not end the current window.
    watch.disarm(&[1; PROBE_NONCE_BYTES]);
    assert!(watch.arm([3; PROBE_NONCE_BYTES], now).is_err());
    drop(second);
    assert!(watch.arm([3; PROBE_NONCE_BYTES], now).is_ok());
}

#[tokio::test]
async fn preface_matches_only_the_exact_armed_nonce() {
    let watch = ProbeWatch::default();
    let nonce: [u8; PROBE_NONCE_BYTES] = std::array::from_fn(|index| index as u8);
    let mut armed = watch.arm(nonce, Instant::now()).unwrap();
    let preface = |nonce: &[u8; PROBE_NONCE_BYTES]| {
        let mut preface = [0; PROBE_PREFACE_BYTES];
        preface[..PROBE_MAGIC.len()].copy_from_slice(PROBE_MAGIC);
        preface[PROBE_MAGIC.len()..].copy_from_slice(nonce);
        preface
    };
    for position in [0, PROBE_NONCE_BYTES / 2, PROBE_NONCE_BYTES - 1] {
        let mut wrong = nonce;
        wrong[position] ^= 0x80;
        assert!(
            !watch.match_preface(&preface(&wrong)),
            "a nonce differing at byte {position} must not match"
        );
    }
    assert!(watch.match_preface(&preface(&nonce)));
    assert!(timeout(Duration::from_secs(30), &mut armed)
        .await
        .expect("matching probe preface did not fire the armed watch")
        .is_ok());
}

// ---- probe answers ----

/// The rendezvous worker only connects and writes the preface; it never
/// reads. So "connected" means only that something at the port accepted the
/// connection. Without a knock that is no evidence of unreachability (the
/// listener may have been busy and dropped it unread): no negative verdict is
/// stored, the mapping is kept, and the probe is retried soon.
#[tokio::test(start_paused = true)]
async fn port_accepted_without_knock_is_inconclusive_not_unreachable() {
    let now = Instant::now();
    let mut mapping = controller(FakeIgd::default(), [], now);
    mapping.echo.set_knocks([false, true]);
    mapping
        .echo
        .accepted_without_knock
        .lock()
        .unwrap()
        .push_back(true);
    let update = mapping.refresh(now, &lan()).await;
    assert!(
        mapping.memory.rows.lock().unwrap().is_empty(),
        "an accepted but unattributed probe must not store a negative verdict"
    );
    assert!(!update.withdraw_immediately);
    assert!(mapping.held.is_some(), "the mapping must be kept");
    assert!(mapping.client.released.is_empty());
    assert!(matches!(mapping.state(), MappingState::Gated { .. }));
    assert_eq!(mapping.reachability(), None);
    mapping.refresh(now + Duration::from_secs(60), &lan()).await;
    assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
    assert!(mapping.candidate().is_some(), "{:?}", mapping.state());
}

/// A probe the worker could not deliver at all (nothing accepted it) is still
/// an ordinary miss.
#[tokio::test(start_paused = true)]
async fn refused_probe_connection_is_still_a_miss() {
    let now = Instant::now();
    let mut mapping = controller(FakeIgd::default(), [], now);
    mapping.echo.set_knocks([false]);
    mapping.refresh(now, &lan()).await;
    assert_eq!(
        mapping
            .memory
            .rows
            .lock()
            .unwrap()
            .get(&default_fingerprint())
            .map(|row| row.verdict),
        Some(WanReachabilityVerdict::UnreachableFromProbeVantage)
    );
    assert_eq!(mapping.client.released_ports(), vec![7841]);
}

// ---- router answers ----

/// A router that accepted the add but whose list cannot be read keeps the
/// requested port: on a renewal it is the live mapping, and deleting it would
/// withdraw a working candidate. The reachability probe checks it end to end.
#[tokio::test]
async fn unreadable_list_after_a_successful_add_keeps_the_requested_port() {
    let mut router = FakeRouter::listing([]);
    router.list_error = Some("SOAP transport failed".into());
    let result = map_default_port(&router).await;
    assert_eq!(result, Ok(7841));
    assert!(
        router.removed.lock().unwrap().is_empty(),
        "a list failure must not delete the mapping the router just accepted"
    );
}

/// Each row of the generic list is its own SOAP request, so the whole list
/// needs more than one request's budget. Here every row takes 1.2 s: one 3 s
/// budget around the whole list would fail on the third row.
#[tokio::test]
async fn native_list_budget_covers_several_prompt_rows() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway = loopback_gateway(listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for index in 0..4u16 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            assert!(socket.read(&mut buf).await.unwrap() > 0);
            let (status, body) = if index < 3 {
                tokio::time::sleep(Duration::from_millis(1200)).await;
                (
                    "200 OK",
                    format!(
                        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewRemoteHost></NewRemoteHost><NewExternalPort>{}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>7841</NewInternalPort><NewInternalClient>192.168.3.4</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>other</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#,
                        20000 + index
                    ),
                )
            } else {
                (
                    "500 Internal Server Error",
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>713</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#.to_string(),
                )
            };
            let _ = socket
                .write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });
    let entries = gateway
        .list_tcp_entries()
        .await
        .expect("a list of prompt rows must fit the listing budget");
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.external_port)
            .collect::<Vec<_>>(),
        vec![20000, 20001, 20002]
    );
    server.await.unwrap();
}

/// A router whose list has 40 rows and takes 100 ms for each, longer than one
/// request may take. Our entry is the last row. Returns the ports it was asked
/// to delete.
async fn router_with_a_long_list() -> (NativeGateway, Arc<Mutex<Vec<u16>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const ROWS: u16 = 40;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut gateway = loopback_gateway(listener.local_addr().unwrap());
    gateway.control_schema.insert(
        "DeletePortMapping".into(),
        vec!["NewExternalPort".into(), "NewProtocol".into()],
    );
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&deleted);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buf = [0; 4096];
            while !request.ends_with(b"</s:Envelope>") {
                match socket.read(&mut buf).await {
                    Ok(read) if read > 0 => request.extend_from_slice(&buf[..read]),
                    _ => break,
                }
            }
            let request = String::from_utf8(request).unwrap();
            let number = |field: &str| -> Option<u16> {
                let (_, rest) = request.split_once(&format!("<{field}>"))?;
                rest.split_once('<')?.0.parse().ok()
            };
            let (status, answer) = if let Some(port) = number("NewExternalPort") {
                seen.lock().unwrap().push(port);
                (
                    "200 OK",
                    r#"<u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/>"#.to_string(),
                )
            } else if let Some(index) = number("NewPortMappingIndex").filter(|row| *row < ROWS) {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let (port, description) = if index == ROWS - 1 {
                    (7841, IGD_MAPPING_DESCRIPTION)
                } else {
                    (20000 + index, "other")
                };
                (
                    "200 OK",
                    format!(
                        r#"<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>7841</NewInternalPort><NewInternalClient>192.168.3.4</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:GetGenericPortMappingEntryResponse>"#
                    ),
                )
            } else {
                (
                    "500 Internal Server Error",
                    r#"<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>713</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault>"#.to_string(),
                )
            };
            let body = format!(
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>{answer}</s:Body></s:Envelope>"#
            );
            // A lookup that ran out of time has closed its connection.
            let _ = socket
                .write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });
    (gateway, deleted)
}

/// Turning the port mapping off closes the port on a router with a long list
/// too, and so does the cleanup of an old entry while the mapping stays on. An
/// old entry isn't deleted at shutdown when there is no time to read the list:
/// the router may be another one with the same address.
#[tokio::test]
async fn a_long_router_list_does_not_leave_our_port_open() {
    let run = |case: &'static str| async move {
        let now = Instant::now();
        let (gateway, deleted) = router_with_a_long_list().await;
        let watch = ProbeWatch::default();
        let client = NativeIgdPortMapper {
            gateway: Some(Arc::new(gateway)),
            mapping_entries: None,
            interfaces: None,
        };
        let mut mapping = PortMappingController::new_with_unix_ms(
            client,
            FakeEcho::new([], watch.clone()),
            FakeMemory::default(),
            watch,
            7841,
            now,
            1_789_000_000_000,
        );
        let held = HeldMapping::new(ip(LAN), 7841, GrantedLease::Permanent, now);
        mapping.hold_mapping(held);
        match case {
            "turned off" => mapping.shutdown().await,
            "old entry" => {
                mapping.retire_held(now);
                mapping.retry_deletes(now).await;
            }
            _ => {
                mapping.retire_held(now);
                mapping.shutdown().await;
            }
        }
        let deleted = deleted.lock().unwrap().clone();
        (deleted, mapping.pending_deletes.len())
    };
    let (off, old, old_at_shutdown) = tokio::join!(
        run("turned off"),
        run("old entry"),
        run("old entry at shutdown"),
    );
    assert_eq!(off, (vec![7841], 0));
    assert_eq!(old, (vec![7841], 0));
    assert_eq!(old_at_shutdown, (vec![], 1));
}

/// Some routers misreport the internal port of the row they just created. The
/// row at the requested port that is ours by client and description is the
/// mapping the router confirmed; an older exact row elsewhere is not.
#[test]
fn assigned_port_accepts_our_row_at_the_requested_port_despite_its_internal_port() {
    let entries = [
        listed(25000, "192.168.3.4:7841", IGD_MAPPING_DESCRIPTION),
        listed(7841, "192.168.3.4:1", IGD_MAPPING_DESCRIPTION),
    ];
    assert_eq!(
        pick_assigned_port(&entries, our_addr(), 7841),
        Some(7841),
        "our row at the requested port must win despite a misreported internal port"
    );
    let foreign = [
        listed(25000, "192.168.3.4:7841", IGD_MAPPING_DESCRIPTION),
        listed(7841, "192.168.3.77:7841", "someone-else"),
    ];
    assert_eq!(pick_assigned_port(&foreign, our_addr(), 7841), Some(25000));
}

#[tokio::test]
async fn fallback_port_zero_is_refused() {
    let mut router = FakeRouter::listing([]);
    router.add_results = Mutex::new(VecDeque::from([Err(PreferredPortRefusal::Other(
        "refused".into(),
    ))]));
    router.any_port_result = Ok(0);
    let result = map_default_port(&router).await;
    assert!(
        result.as_ref().is_err_and(|error| error.contains("port 0")),
        "{result:?}"
    );
}

/// The router-chosen fallback port is checked against the router's own list,
/// as the requested port is, so a misreported port is never published.
#[tokio::test]
async fn fallback_port_is_verified_against_the_list() {
    let mut router = FakeRouter::listing([]);
    router.add_results = Mutex::new(VecDeque::from([Err(PreferredPortRefusal::Other(
        "refused".into(),
    ))]));
    router.unlisted_adds = true;
    let result = map_default_port(&router).await;
    assert!(
        result.is_err(),
        "an unlisted fallback port must not be used: {result:?}"
    );
    assert_eq!(*router.removed.lock().unwrap(), vec![61214]);

    let router = FakeRouter::listing([]);
    *router.add_results.lock().unwrap() =
        VecDeque::from([Err(PreferredPortRefusal::Other("refused".into()))]);
    let result = map_default_port(&router).await;
    assert_eq!(result, Ok(61214));
}

/// A router that accepts only permanent mappings (UPnP 725) gets the same
/// request again with lease 0 instead of being treated as unsupported.
#[tokio::test]
async fn permanent_lease_only_router_is_retried_with_lease_zero() {
    let router = FakeRouter::listing([]);
    *router.add_results.lock().unwrap() =
        VecDeque::from([Err(PreferredPortRefusal::PermanentLeaseOnly("725".into()))]);
    let result = map_default_port(&router).await;
    assert_eq!(result, Ok(7841));
    assert_eq!(
        *router.add_leases.lock().unwrap(),
        vec![(7841, 3600), (7841, 0)]
    );
    assert_eq!(*router.any_port_calls.lock().unwrap(), 0);
}

/// When the gateway is no longer reachable from this host's addresses, the
/// remembered gateway address may belong to another network's router. The
/// held mapping is deleted only if that router lists the entry as ours.
#[tokio::test]
async fn stale_mapping_is_deleted_only_when_the_router_lists_it_as_ours() {
    for (entry, expect_removed) in [(foreign_entry(), false), (own_entry(), true)] {
        let now = Instant::now();
        let fake = FakeIgd {
            router: Some(FakeRouter::listing([])),
            ..Default::default()
        };
        let mut mapping = controller(fake, [], now);
        mapping.refresh(now, &lan()).await;
        assert!(mapping.held.is_some());
        let router = mapping.client.router.as_ref().unwrap();
        router.entry_at.lock().unwrap().insert(7841, entry.clone());
        router.removed.lock().unwrap().clear();
        mapping.client.bound_interface = Err("no route to the old gateway".into());
        let update = mapping.refresh(now + Duration::from_secs(60), &lan()).await;
        assert!(update.withdraw_immediately);
        assert!(mapping.held.is_none());
        assert_eq!(mapping.client.released, vec![(7841, our_addr())]);
        assert_eq!(
            scripted_router(&mapping)
                .removed
                .lock()
                .unwrap()
                .contains(&7841),
            expect_removed,
            "{entry:?}"
        );
    }
}

// ---- lifecycle ----

/// If the refresh budget cancels the first mapping request, the router may
/// already hold that mapping although the controller never learned its port.
/// Shutdown still releases the requested port, after checking it is ours.
#[tokio::test(start_paused = true)]
async fn mapping_request_cut_off_by_the_refresh_budget_is_released() {
    let now = Instant::now();
    let fake = FakeIgd {
        mute_map: true,
        ..Default::default()
    };
    let mut mapping = controller(fake, [], now);
    mapping.refresh(now, &lan()).await;
    assert!(matches!(mapping.state(), MappingState::Lost { .. }));
    assert_eq!(
        mapping.client.released,
        vec![(7841, our_addr())],
        "a mapping request cut off mid-flight must be released"
    );
    assert!(mapping.pending_mapping.is_none());
}

/// A same-port renewal that lands less than a minute after a successful echo
/// retry keeps publishing the candidate that retry verified, instead of
/// withdrawing it only because the echo is rate limited.
#[tokio::test(start_paused = true)]
async fn throttled_same_port_renewal_keeps_the_verified_candidate() {
    let now = Instant::now();
    let mut mapping = controller(FakeIgd::default(), [], now);
    mapping.echo.set_knocks([false, true]);
    mapping
        .echo
        .probe_errors
        .lock()
        .unwrap()
        .push_back("HTTP 503".into());
    refresh_at(&mut mapping, now).await;
    assert!(matches!(mapping.state(), MappingState::Gated { .. }));
    refresh_at(
        &mut mapping,
        now + MAPPING_RENEW_AFTER - Duration::from_secs(30),
    )
    .await;
    assert!(mapping.candidate().is_some(), "{:?}", mapping.state());
    let update = refresh_at(&mut mapping, now + MAPPING_RENEW_AFTER).await;
    assert_eq!(mapping.client.requested.len(), 2, "the lease was renewed");
    assert!(
        !update.withdraw_immediately && mapping.candidate().is_some(),
        "a rate-limited echo must not withdraw a candidate verified seconds ago: {:?}",
        mapping.state()
    );
    assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_verified_port_move_withdraws_the_old_candidate_immediately() {
    let now = Instant::now();
    let fake = FakeIgd {
        mappings: VecDeque::from([Ok(7841), Ok(25845)]),
        ..FakeIgd::default()
    };
    let mut mapping = controller(fake, [], now);
    mapping.refresh(now, &lan()).await;
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    let update = mapping.refresh(now + MAPPING_RENEW_AFTER, &lan()).await;
    assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:25845");
    assert!(
        update.withdraw_immediately,
        "do not settle a candidate whose old port has been released"
    );
}

/// The monotonic clock stops while the machine sleeps, but the router's lease
/// does not. After a sleep longer than the lease, the mapping is renewed and
/// re-verified at the first refresh instead of half an hour of awake time later.
#[tokio::test(start_paused = true)]
async fn sleep_longer_than_the_lease_renews_and_reverifies_at_once() {
    let now = Instant::now();
    let wall = Arc::new(AtomicU64::new(1_789_000_000_000));
    let mut mapping = controller(FakeIgd::default(), [], now);
    let clock = Arc::clone(&wall);
    mapping.wall_clock = Arc::new(move || clock.load(Ordering::SeqCst));
    mapping.wall_origin_ms = wall.load(Ordering::SeqCst);
    mapping.refresh(now, &lan()).await;
    assert!(mapping.candidate().is_some());
    // An entry on a router the computer has left ends during the sleep too.
    mapping.remember_delete(MappingDelete {
        gateway: 7,
        external_port: 2001,
        internal_addr: our_addr(),
        drop_at: now + Duration::from_secs(3600),
    });

    // Ten awake seconds pass with no sleep: nothing to do.
    wall.fetch_add(10_000, Ordering::SeqCst);
    let update = mapping.refresh(now + Duration::from_secs(10), &lan()).await;
    assert_eq!(update, MappingUpdate::UNCHANGED);
    assert_eq!(mapping.client.requested.len(), 1);
    assert_eq!(mapping.pending_deletes.len(), 1);

    // The machine sleeps for two hours; the monotonic clock moves 5 s.
    wall.fetch_add(2 * 3600 * 1000 + 5_000, Ordering::SeqCst);
    mapping.refresh(now + Duration::from_secs(15), &lan()).await;
    assert_eq!(
        mapping.client.requested.len(),
        2,
        "a sleep longer than the lease must renew the mapping at once"
    );
    assert!(mapping.pending_deletes.is_empty());
    assert_eq!(
        mapping.echo.probes.lock().unwrap().len(),
        2,
        "the renewed mapping must be verified again"
    );
    assert!(mapping.candidate().is_some(), "{:?}", mapping.state());
    // Unix times include the sleep.
    assert_eq!(
        mapping.unix_ms(now + Duration::from_secs(15)),
        1_789_000_000_000 + 2 * 3600 * 1000 + 15_000
    );
}

/// While a cached negative verdict is live for the current address, the
/// regular 30-minute re-check only asks for the public address; it does not
/// add a router mapping just to delete it again. Over the rest of a day-long
/// verdict that is 47 echoes and no router writes (it was 47 adds and 47
/// deletes).
#[tokio::test(start_paused = true)]
async fn cached_negative_recheck_observes_the_address_without_router_writes() {
    let now = Instant::now();
    let mut mapping = controller(FakeIgd::default(), [], now);
    mapping.echo.set_knocks([false, false, false]);
    refresh_at(&mut mapping, now).await;
    refresh_at(&mut mapping, now + Duration::from_secs(600)).await;
    let confirmed_at = now + Duration::from_secs(4200);
    refresh_at(&mut mapping, confirmed_at).await;
    assert_eq!(mapping.echo.probes.lock().unwrap().len(), 3);
    let row = negative_row(&mapping);
    assert_eq!(verdict_lifetime_ms(row), 86_400_000);

    let adds_before = mapping.client.requested.len();
    let deletes_before = mapping.client.released.len();
    let echoes_before = mapping.echo.binds.lock().unwrap().len();
    let ticks = 47u32;
    for tick in 1..=ticks {
        refresh_at(&mut mapping, confirmed_at + MAPPING_RETRY_AFTER * tick).await;
        assert!(matches!(
            mapping.state(),
            MappingState::UnreachableFromProbeVantage { .. }
        ));
    }
    let adds = mapping.client.requested.len() - adds_before;
    let deletes = mapping.client.released.len() - deletes_before;
    let echoes = mapping.echo.binds.lock().unwrap().len() - echoes_before;
    println!("cached-negative day: {adds} router adds, {deletes} router deletes, {echoes} echoes");
    assert_eq!(
        (adds, deletes),
        (0, 0),
        "a live negative verdict must not add and delete router mappings"
    );
    assert_eq!(
        echoes, ticks as usize,
        "the public address is still checked every 30 minutes"
    );
    assert_eq!(mapping.echo.probes.lock().unwrap().len(), 3);
}

/// A changed public address during a cached negative period is a new network:
/// the controller maps and probes it, reusing the address it just observed.
#[tokio::test(start_paused = true)]
async fn cached_negative_recheck_maps_and_probes_a_new_public_address() {
    let now = Instant::now();
    let mut mapping = controller(
        FakeIgd::default(),
        [Ok(ip([8, 8, 8, 8])), Ok(ip([9, 9, 9, 9]))],
        now,
    );
    mapping.echo.set_knocks([false, true]);
    refresh_at(&mut mapping, now).await;
    assert!(matches!(
        mapping.state(),
        MappingState::UnreachableFromProbeVantage { .. }
    ));
    refresh_at(&mut mapping, now + Duration::from_secs(600)).await;
    assert_eq!(
        mapping.echo.binds.lock().unwrap().len(),
        2,
        "one echo per check"
    );
    assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
    assert_eq!(mapping.candidate().unwrap().addr, "9.9.9.9:7841");
}

// ---- work kept off the async workers ----

/// Runs `work` as a task on a one-worker runtime with `hook` parked inside its
/// blocking section, and reports whether an unrelated async task still ran.
async fn async_worker_progressed<F>(
    set_hook: impl FnOnce(Box<dyn FnOnce() + Send>),
    work: F,
) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let (park, progress) = crate::runtime::async_progress_probe::probe();
    set_hook(Box::new(park));
    let task = tokio::spawn(work);
    let progressed = progress.await.unwrap();
    task.await.unwrap();
    progressed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn verdict_store_calls_run_off_the_async_worker() {
    let (dir, store) = temp_store("off-worker");
    let memory = Arc::new(StoredReachabilityMemory::new(Arc::clone(&store)));
    let row = verdict_row(
        default_fingerprint(),
        WanReachabilityVerdict::UnreachableFromProbeVantage,
        1_789_000_600_000,
    );

    let writer = Arc::clone(&memory);
    let written = row.clone();
    let progressed = async_worker_progressed(|park| memory.blocking_hook.set(park), async move {
        writer.record(&written).await.unwrap()
    })
    .await;
    assert!(
        progressed,
        "storing a verdict blocked the async worker until the store was released"
    );

    let reader = Arc::clone(&memory);
    let progressed = async_worker_progressed(|park| memory.blocking_hook.set(park), async move {
        assert_eq!(
            reader.verdict(&default_fingerprint()).await.unwrap(),
            Some(row)
        );
    })
    .await;
    assert!(
        progressed,
        "reading a verdict blocked the async worker until the store was released"
    );
    drop((memory, store));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn address_echo_prefers_hybrid_tls_with_x25519_fallback() {
    let (dir, store) = temp_store("address-echo-hybrid-tls");
    let secrets = crate::secret_source::SecretSource::from_keypair(
        Arc::new(fed_core::identity::DeviceKeypair::generate().unwrap()),
        store,
    );
    let echo = RendezvousAddressEcho::from_control_url("wss://127.0.0.1/v1/ws", Arc::new(secrets))
        .unwrap();
    let groups = &echo.tls_config.crypto_provider().kx_groups;
    assert_eq!(groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    assert!(groups
        .iter()
        .any(|group| group.name() == rustls::NamedGroup::X25519));
    let mut client = rustls::ClientConnection::new(
        Arc::clone(&echo.tls_config),
        "rdv.example".try_into().unwrap(),
    )
    .unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    crate::hybrid_tls::assert_client_hello(&hello);
    drop(echo);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn echo_credential_read_runs_off_the_async_worker() {
    let missing = std::env::temp_dir().join(format!(
        "fed-echo-off-worker-{}/credential.json",
        std::process::id()
    ));
    let echo = Arc::new(
        RendezvousAddressEcho::with_binder(
            "wss://127.0.0.1/v1/ws",
            crate::secret_source::SecretSource::for_test(
                &missing,
                Arc::new(fed_core::identity::DeviceKeypair::generate().unwrap()),
            )
            .unwrap(),
            Arc::new(RecordingBinder::default()),
        )
        .unwrap(),
    );
    let observer = Arc::clone(&echo);
    let progressed = async_worker_progressed(|park| echo.blocking_hook.set(park), async move {
        assert!(observer.observe(&interface()).await.is_err());
    })
    .await;
    assert!(
        progressed,
        "reading the rendezvous credential blocked the async worker"
    );
}

// ---- stored verdict growth ----

/// Expired verdicts are kept for a day so a restart can still read how many
/// probes had missed, then deleted when a later verdict is stored, so the
/// table does not keep one row for every network ever joined.
#[test]
fn verdict_rows_are_deleted_a_day_after_they_expire() {
    let (dir, store) = temp_store("verdict-prune");
    let start = 1_789_000_000_000u64;
    let day = 86_400_000u64;
    let row = |seed: u8, verified: u64, expires: u64| WanReachabilityVerdictRow {
        fingerprint: [seed; 32],
        verdict: WanReachabilityVerdict::UnreachableFromProbeVantage,
        observed_ip: "8.8.8.8".to_string(),
        port: 7841,
        verified_unix_ms: verified,
        expires_unix_ms: expires,
    };
    let old = row(1, start, start + 600_000);
    store.wan_upsert_reachability_verdict(&old).unwrap();
    // Exactly one day after the old row expired: it is still kept.
    let boundary = row(2, start + 600_000 + day, start + 600_000 + 2 * day);
    store.wan_upsert_reachability_verdict(&boundary).unwrap();
    assert_eq!(store.wan_reachability_verdict(&[1; 32]).unwrap(), Some(old));
    // One millisecond later it is gone; live rows and the row being stored stay.
    let later = row(3, start + 600_000 + day + 1, start + 600_000 + day + 2);
    store.wan_upsert_reachability_verdict(&later).unwrap();
    assert_eq!(store.wan_reachability_verdict(&[1; 32]).unwrap(), None);
    assert_eq!(
        store.wan_reachability_verdict(&[2; 32]).unwrap(),
        Some(boundary)
    );
    assert_eq!(
        store.wan_reachability_verdict(&[3; 32]).unwrap(),
        Some(later)
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}
