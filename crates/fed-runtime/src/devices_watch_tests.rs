// `callosum.devices_watch`: the first notice is the devices_read reply, a
// tunnel change sends one notice, changes inside one interval are folded into
// one notice, the watch ends with StreamEnd when its request or route ends or
// the process shuts down, and callers and params are checked like devices_read.

use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
use fed_core::identity::{DeviceKeypair, PublicKey};
use serde_json::json;
use std::sync::Mutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const LISTEN: &str = "127.0.0.1:7841";
const LAN: &str = "192.168.1.2:7841";

fn request() -> Value {
    json!({"method": DEVICES_WATCH_OPERATION, "params": {}})
}

/// A fixture whose one profile peer is a verified phone on the roster.
fn fixture_with_phone(tag: &str) -> (InventoryFixture, PublicKey) {
    let peer = DeviceKeypair::generate().unwrap().public();
    let fixture = InventoryFixture::new(tag, peer);
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Phone);
    fixture.runtime.publish_roster_entry_startup(peer, entry);
    (fixture, peer)
}

fn count_approval_queries(fixture: &InventoryFixture) -> Arc<std::sync::atomic::AtomicUsize> {
    use rusqlite::hooks::{AuthAction, Authorization};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let queries = Arc::new(AtomicUsize::new(0));
    fixture
        .shared
        .store
        .observe_sql_for_test({
            let queries = Arc::clone(&queries);
            move |ctx| {
                if matches!(
                    ctx.action,
                    AuthAction::Read {
                        table_name: "peer_sharing",
                        column_name: "approval_kind"
                    }
                ) {
                    queries.fetch_add(1, Ordering::Relaxed);
                }
                Authorization::Allow
            }
        })
        .unwrap();
    queries
}

#[test]
fn devices_inventory_skips_approval_reads_without_declarations() {
    let (fixture, _) = fixture_with_phone("inventory-without-sharing");
    let queries = count_approval_queries(&fixture);
    let body = fixture.runtime.devices_read().unwrap();
    assert_eq!(body["devices"][0]["shares"], json!([]));
    assert_eq!(queries.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[test]
fn devices_inventory_batches_eligible_switches_in_one_query() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let fixture = crate::sharing::tests::setup(peer);
    let other = DeviceKeypair::generate().unwrap().public();
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Computer);
    fixture.runtime.publish_roster_entry_startup(other, entry);
    let queries = count_approval_queries(&fixture);
    let body = fixture.runtime.devices_read().unwrap();
    let devices = body["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 2);
    for row in devices {
        assert_eq!(row["shares"][0]["module"], "claustrum");
        assert_eq!(row["shares"][0]["enabled"], false);
    }
    assert_eq!(queries.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// Run the production watch for `caller` on its own task. Notices arrive on
/// the returned channel; cancelling the token stands in for the request's
/// cancellation.
fn start(
    fixture: &InventoryFixture,
    caller: Principal,
    value: Value,
) -> (
    mpsc::UnboundedReceiver<Vec<u8>>,
    CancellationToken,
    JoinHandle<HandlerOutcome>,
) {
    let runtime = Arc::clone(&fixture.runtime);
    let (notices, received) = mpsc::unbounded_channel();
    let ended = CancellationToken::new();
    let stop = ended.clone();
    let task = tokio::spawn(async move {
        serve(
            Some(&runtime),
            Some(&caller),
            &value,
            Some(LISTEN.parse().unwrap()),
            || Some(vec![LAN.to_string()]),
            move |notice| {
                let sent = notices.send(notice).is_ok();
                async move { sent }
            },
            stop.cancelled_owned(),
            NOTICE_INTERVAL,
        )
        .await
    });
    (received, ended, task)
}

async fn next_notice(received: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Value {
    let body = tokio::time::timeout(Duration::from_secs(30), received.recv())
        .await
        .expect("a notice within five seconds")
        .expect("the watch is still running");
    serde_json::from_slice(&body).unwrap()
}

async fn devices_read_reply(fixture: &InventoryFixture) -> Vec<u8> {
    match devices_read::handle_value(
        Some(&fixture.runtime),
        Some(&Principal::Direct),
        &json!({"method": crate::DEVICES_READ_OPERATION, "params": {}}),
        Some(LISTEN.parse().unwrap()),
        Some(vec![LAN.to_string()]),
    )
    .await
    {
        HandlerOutcome::Response(body) => body,
        other => panic!("devices_read refused: {other:?}"),
    }
}

#[tokio::test]
async fn first_notice_is_the_devices_read_reply_body() {
    let (fixture, peer) = fixture_with_phone("devices-watch-first");
    fixture.shared.health.set_for_peer(peer, "phone", "dialing");
    let (mut received, ended, task) = start(&fixture, Principal::Direct, request());
    let first = tokio::time::timeout(Duration::from_secs(30), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        String::from_utf8(first).unwrap(),
        String::from_utf8(devices_read_reply(&fixture).await).unwrap(),
        "the first notice is byte for byte the devices_read reply"
    );
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn a_tunnel_change_sends_exactly_one_notice() {
    let (fixture, peer) = fixture_with_phone("devices-watch-tunnel");
    let health = Arc::clone(&fixture.shared.health);
    health.set_for_peer(peer, "phone", "dialing");
    let (mut received, ended, task) = start(&fixture, Principal::Direct, request());
    assert_eq!(
        next_notice(&mut received).await["devices"][0]["tunnel"],
        "dialing"
    );
    health.set_for_peer(peer, "phone", "established");
    let changed = next_notice(&mut received).await;
    assert_eq!(changed["devices"][0]["tunnel"], "established");
    assert_eq!(
        serde_json::to_vec(&changed).unwrap(),
        devices_read_reply(&fixture).await,
        "a later notice is a fresh full devices_read snapshot"
    );
    // Nothing else changed, so the next re-reads send nothing.
    assert!(
        tokio::time::timeout(Duration::from_millis(2500), received.recv())
            .await
            .is_err(),
        "an unchanged inventory sends no further notice"
    );
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn a_new_account_name_for_this_computer_sends_a_notice() {
    use crate::runtime::qr_pairing_tests::Fixture;
    let f = Fixture::new();
    let fixture = InventoryFixture::with_store(
        "devices-watch-account-name",
        f.phone,
        Arc::clone(&f.store),
        Arc::clone(&f.local),
    );
    let (mut received, ended, task) = start(&fixture, Principal::Direct, request());
    assert_eq!(
        next_notice(&mut received).await["self"]["account_name"],
        Value::Null
    );
    let own = f.local.public();
    let binding = f.store.qr_account_binding().unwrap().unwrap();
    f.store
        .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
            &[(own, &[][..], None, None, false)],
            2,
            &[],
            &[(own, "Studio Mac")],
            Some(&binding),
            &[],
            Some(own),
            None,
        )
        .unwrap();
    let named = next_notice(&mut received).await;
    assert_eq!(named["self"]["account_name"], "Studio Mac");
    assert_eq!(named["self"]["fingerprint"], own.fingerprint());
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

/// An in-memory inventory the watch loop re-reads, with each notice's send
/// time recorded on the paused test clock.
#[derive(Clone, Default)]
struct FakeInventory {
    current: Arc<Mutex<Value>>,
    sent: Arc<Mutex<Vec<(tokio::time::Instant, Value)>>>,
}

impl FakeInventory {
    fn set(&self, path: &[&str], value: Value) {
        let mut current = self.current.lock().unwrap();
        let mut slot = &mut *current;
        for step in path {
            slot = match step.parse::<usize>() {
                Ok(index) => &mut slot[index],
                Err(_) => &mut slot[*step],
            };
        }
        *slot = value;
    }

    fn sent(&self) -> Vec<(tokio::time::Instant, Value)> {
        self.sent.lock().unwrap().clone()
    }

    fn spawn(&self, ended: CancellationToken) -> JoinHandle<HandlerOutcome> {
        let current = Arc::clone(&self.current);
        let sent = Arc::clone(&self.sent);
        tokio::spawn(async move {
            run(
                move || {
                    let snapshot = current.lock().unwrap().clone();
                    async move { Ok(snapshot) }
                },
                move |notice| {
                    sent.lock().unwrap().push((
                        tokio::time::Instant::now(),
                        serde_json::from_slice(&notice).unwrap(),
                    ));
                    async { true }
                },
                ended.cancelled_owned(),
                NOTICE_INTERVAL,
            )
            .await
        })
    }
}

#[tokio::test(start_paused = true)]
async fn platform_and_pairing_changes_send_fresh_notices() {
    let inventory = FakeInventory::default();
    *inventory.current.lock().unwrap() = json!({
        "devices": [{"fingerprint": "aa", "shares": [], "since_unix_ms": 17}],
        "self": {},
    });
    let ended = CancellationToken::new();
    let task = inventory.spawn(ended.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(inventory.sent().len(), 1);
    for (index, field, value) in [
        (2, "platform", "linux"),
        (3, "pairing", "granted_here"),
        (4, "pairing", "confirmed_both"),
    ] {
        inventory.set(&["devices", "0", field], json!(value));
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let sent = inventory.sent();
        assert_eq!(sent.len(), index);
        let row = &sent.last().unwrap().1["devices"][0];
        assert_eq!(row[field], value);
        assert_eq!(row["shares"], json!([]));
        assert_eq!(row["since_unix_ms"], 17);
    }
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test(start_paused = true)]
async fn account_joined_ms_is_watched_and_never_causes_notices_on_its_own() {
    let inventory = FakeInventory::default();
    *inventory.current.lock().unwrap() = json!({
        "devices": [{"fingerprint": "aa", "device_class": "computer",
            "account_joined_ms": 1735689605000_i64, "since_unix_ms": 1}],
        "self": {"account_joined_ms": 1735689600000_i64},
    });
    let ended = CancellationToken::new();
    let task = inventory.spawn(ended.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        inventory.sent().len(),
        1,
        "the first notice is sent at once"
    );

    inventory.set(&["devices", "0", "since_unix_ms"], json!(2));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        inventory.sent().len(),
        1,
        "a present join time does not change on its own and sends nothing"
    );

    inventory.set(
        &["devices", "0", "account_joined_ms"],
        json!(1735689610000_i64),
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        inventory.sent().len(),
        2,
        "a changed row join time notifies"
    );
    assert_eq!(
        inventory.sent()[1].1["devices"][0]["account_joined_ms"],
        json!(1735689610000_i64)
    );

    inventory.current.lock().unwrap()["devices"][0]
        .as_object_mut()
        .unwrap()
        .remove("account_joined_ms");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(inventory.sent().len(), 3, "losing a row join time notifies");
    assert!(inventory.sent()[2].1["devices"][0]
        .get("account_joined_ms")
        .is_none());

    inventory.set(&["self", "account_joined_ms"], json!(1735689601000_i64));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        inventory.sent().len(),
        4,
        "a changed self join time notifies"
    );
    assert_eq!(
        inventory.sent()[3].1["self"]["account_joined_ms"],
        json!(1735689601000_i64)
    );

    inventory.current.lock().unwrap()["self"]
        .as_object_mut()
        .unwrap()
        .remove("account_joined_ms");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        inventory.sent().len(),
        5,
        "losing the self join time notifies"
    );
    assert!(inventory.sent()[4].1["self"]
        .get("account_joined_ms")
        .is_none());

    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test(start_paused = true)]
async fn changes_inside_one_interval_send_one_coalesced_notice() {
    let inventory = FakeInventory::default();
    *inventory.current.lock().unwrap() = json!({
        "devices": [{"fingerprint": "aa", "trust": "verified", "tunnel": "closed:stale",
            "since_unix_ms": 1, "last_seen_unix_ms": null, "subscriptions_live": 0,
            "release_build": false}],
        "self": {"rendezvous": "connected"},
    });
    let ended = CancellationToken::new();
    let task = inventory.spawn(ended.clone());
    let started = tokio::time::Instant::now();

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        inventory.sent().len(),
        1,
        "the first notice is sent at once"
    );
    inventory.set(&["devices", "0", "tunnel"], json!("dialing"));
    inventory.set(&["devices", "0", "since_unix_ms"], json!(2));
    tokio::time::sleep(Duration::from_millis(400)).await;
    inventory.set(&["devices", "0", "tunnel"], json!("established"));
    inventory.set(&["devices", "0", "carrier"], json!("direct"));
    inventory.set(&["devices", "0", "since_unix_ms"], json!(3));
    tokio::time::sleep(Duration::from_millis(2400)).await;

    let sent = inventory.sent();
    assert_eq!(sent.len(), 2, "two changes in one interval send one notice");
    assert_eq!(sent[1].1["devices"][0]["tunnel"], "established");
    assert_eq!(sent[1].1["devices"][0]["carrier"], "direct");
    assert_eq!(sent[1].1["devices"][0]["since_unix_ms"], 3);
    assert!(
        sent[1].0 - sent[0].0 >= NOTICE_INTERVAL,
        "notices are at least one interval apart"
    );
    assert!(sent[0].0 - started < Duration::from_millis(1));

    // Fields that change without anything a client shows changing send
    // nothing on their own.
    inventory.set(&["devices", "0", "last_seen_unix_ms"], json!(99));
    inventory.set(&["devices", "0", "subscriptions_live"], json!(1));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(inventory.sent().len(), 2);

    // A change to the self section is a change, and its notice carries the
    // other fields' current values too.
    inventory.set(&["self", "rendezvous"], json!("unreachable"));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let sent = inventory.sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[2].1["self"]["rendezvous"], "unreachable");
    assert_eq!(sent[2].1["devices"][0]["last_seen_unix_ms"], 99);

    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn non_direct_callers_and_bad_params_are_refused_before_any_notice() {
    let (fixture, _) = fixture_with_phone("devices-watch-refusals");
    let refusal = |outcome: HandlerOutcome| match outcome {
        HandlerOutcome::Error { code, .. } => code,
        other => panic!("expected a refusal, got {other:?}"),
    };
    for caller in [
        Principal::Unverified,
        Principal::Reserved {
            module_id: "ck".into(),
        },
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
    ] {
        let (mut received, _ended, task) = start(&fixture, caller, request());
        assert_eq!(refusal(task.await.unwrap()), "fed_not_authorized");
        assert!(received.try_recv().is_err(), "no notice before a refusal");
    }
    for value in [
        json!({"method": DEVICES_WATCH_OPERATION}),
        json!({"method": DEVICES_WATCH_OPERATION, "params": null}),
        json!({"method": DEVICES_WATCH_OPERATION, "params": []}),
        json!({"method": DEVICES_WATCH_OPERATION, "params": {"extra": true}}),
    ] {
        let (mut received, _ended, task) = start(&fixture, Principal::Direct, value);
        assert_eq!(refusal(task.await.unwrap()), "fed_bad_request");
        assert!(received.try_recv().is_err(), "no notice before a refusal");
    }
    // An absent route principal is refused too.
    let outcome = serve(
        Some(&fixture.runtime),
        None,
        &request(),
        None,
        || Some(vec![]),
        |_| async { true },
        std::future::pending(),
        NOTICE_INTERVAL,
    )
    .await;
    assert_eq!(refusal(outcome), "fed_not_authorized");
}

/// Serves `callosum.devices_watch` through the real SDK request path, as the
/// direct operator, so the test sees the frames a client would.
struct WatchHandler {
    runtime: Arc<RendezvousRuntime>,
}

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for WatchHandler {
    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let value: Value = serde_json::from_slice(&body).unwrap();
        handle_value(
            Some(&self.runtime),
            Some(&Principal::Direct),
            &value,
            None,
            || Some(vec![]),
            &ctx,
        )
        .await
    }
}

/// How a test ends a running watch.
#[derive(Clone, Copy, Debug)]
enum End {
    /// The subscriber unsubscribes; the SDK signals the same cancellation
    /// when the route is torn down.
    Cancel,
    /// The daemon's drain notice, sent to this module while subscribers are
    /// told `route.closing`.
    Drain,
    /// The process starts shutting down.
    Shutdown,
}

#[tokio::test]
async fn the_watch_ends_with_stream_end_on_cancel_drain_and_shutdown() {
    use subc_client_rs::test_support::{BindIdentity, FrameType, ModuleHarness, RouteTarget};

    async fn first_notice(module: &mut ModuleHarness, corr: u64) -> Value {
        loop {
            let frame = module.next_frame().await.expect("module still connected");
            if frame.header.corr == corr {
                assert_eq!(frame.header.ty, FrameType::StreamData, "{frame:?}");
                return serde_json::from_slice(&frame.body).unwrap();
            }
        }
    }

    for end in [End::Cancel, End::Drain, End::Shutdown] {
        let (fixture, _) = fixture_with_phone("devices-watch-end");
        let runtime = Arc::clone(&fixture.runtime);
        let mut module = ModuleHarness::start(|_| WatchHandler { runtime }, []).await;
        let route = module
            .bind_route(
                subc_client_rs::RouteBindRequest::new(
                    subc_client_rs::RouteHandle::detached(7, 1),
                    RouteTarget::ManagementSurface {
                        module_id: "callosum".into(),
                    },
                    BindIdentity::new("test", "test"),
                )
                .with_principal(Principal::Direct),
            )
            .await;
        let corr = module
            .send_request(route, serde_json::to_vec(&request()).unwrap())
            .await;
        assert!(first_notice(&mut module, corr).await["devices"].is_array());
        match end {
            End::Cancel => module.cancel_request(route, corr).await,
            End::Drain => {
                fixture.shared.health.serving_drain().begin_draining();
            }
            End::Shutdown => fixture.shared.shutdown.cancel(),
        }
        let terminal =
            tokio::time::timeout(Duration::from_secs(30), module.read_reply(route, corr))
                .await
                .unwrap_or_else(|_| panic!("the watch did not end promptly after {end:?}"));
        assert_eq!(
            terminal.header.ty,
            FrameType::StreamEnd,
            "{end:?}: {terminal:?}"
        );
        module.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn late_devices_watcher_gets_an_immediate_first_notice_then_waits() {
    let snapshot = |version, last_seen, exposed| {
        Some(Ok(feed_snapshot(serde_json::json!({
            "version": version,
            "devices": [{"last_seen_unix_ms":last_seen,"exposed":exposed}]
        }))))
    };
    let (publish, snapshots) = watch::channel(snapshot(1, 0, 0.0));
    let feed = Arc::new(FeedHandle {
        snapshots,
        stop: CancellationToken::new(),
    });
    let (send, mut notices) = mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let follower = tokio::spawn(follow(
        feed,
        move |body| std::future::ready(send.send(body).is_ok()),
        stop.clone().cancelled_owned(),
        NOTICE_INTERVAL,
    ));
    assert_eq!(next_notice(&mut notices).await["version"], 1);
    tokio::time::advance(Duration::from_millis(100)).await;
    publish.send_replace(snapshot(2, 0, 0.0));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), notices.recv())
            .await
            .is_err(),
        "the second notice followed the first too soon"
    );
    publish.send_replace(snapshot(3, 0, 0.0));
    assert_eq!(next_notice(&mut notices).await["version"], 3);
    for (last_seen, exposed) in [(1, 0.0), (1, -0.0)] {
        publish.send_replace(snapshot(3, last_seen, exposed));
        assert!(tokio::time::timeout(NOTICE_INTERVAL * 2, notices.recv())
            .await
            .is_err());
    }
    publish.send_replace(snapshot(4, 1, -0.0));
    let changed = next_notice(&mut notices).await;
    assert_eq!(changed["version"], 4);
    assert_eq!(changed["devices"][0]["last_seen_unix_ms"], 1);
    assert!(changed["devices"][0]["exposed"]
        .as_f64()
        .unwrap()
        .is_sign_negative());
    stop.cancel();
    assert!(matches!(follower.await.unwrap(), HandlerOutcome::Streamed));
}

/// Every open watch follows one shared inventory reader. Each watch used to
/// run its own, so three open watches cost three full inventory reads per
/// interval; now they cost one, and the reader stops when the last watch
/// closes.
#[tokio::test]
async fn open_watches_share_one_inventory_reader() {
    let (fixture, peer) = fixture_with_phone("devices-watch-shared-reader");
    fixture.shared.health.set_for_peer(peer, "phone", "dialing");
    let interval = Duration::from_millis(200);
    let mut watches = Vec::new();
    for _ in 0..3 {
        let runtime = Arc::clone(&fixture.runtime);
        let (notices, received) = mpsc::unbounded_channel();
        let ended = CancellationToken::new();
        let stop = ended.clone();
        let task = tokio::spawn(async move {
            serve(
                Some(&runtime),
                Some(&Principal::Direct),
                &request(),
                Some(LISTEN.parse().unwrap()),
                || Some(vec![LAN.to_string()]),
                move |notice| {
                    let sent = notices.send(notice).is_ok();
                    async move { sent }
                },
                stop.cancelled_owned(),
                interval,
            )
            .await
        });
        watches.push((received, ended, task));
    }
    for (received, _, _) in &mut watches {
        assert_eq!(
            next_notice(received).await["devices"][0]["tunnel"],
            "dialing"
        );
    }

    let before = fixture.runtime.inventory_read_count();
    tokio::time::sleep(interval * 5).await;
    let reads = fixture.runtime.inventory_read_count() - before;
    assert!(
        reads <= 8,
        "three open watches made {reads} inventory reads in five intervals; \
         one shared reader makes about five"
    );
    assert!(
        reads >= 2,
        "the shared reader stopped re-reading while watches were open: {reads} reads"
    );

    // A change still reaches every open watch.
    fixture
        .shared
        .health
        .set_for_peer(peer, "phone", "established");
    for (received, _, _) in &mut watches {
        assert_eq!(
            next_notice(received).await["devices"][0]["tunnel"],
            "established"
        );
    }

    for (_, ended, task) in watches {
        ended.cancel();
        assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    }
    // Let a read already under way finish, then nothing more is read.
    tokio::time::sleep(interval * 2).await;
    let after_close = fixture.runtime.inventory_read_count();
    tokio::time::sleep(interval * 3).await;
    assert_eq!(
        fixture.runtime.inventory_read_count(),
        after_close,
        "the shared reader kept reading after every watch closed"
    );
}

/// A computer with one paired phone and fixed keys.
fn local_network_fixture() -> InventoryFixture {
    let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let mut seed = InventoryFixture::new("devices-local-network", peer);
    let mut key_bytes = [0x21; 65];
    key_bytes[0] = 1;
    let mut fixture = InventoryFixture::with_store(
        "devices-local-network",
        peer,
        Arc::clone(&seed.shared.store),
        Arc::new(DeviceKeypair::from_secret_bytes(&key_bytes).unwrap()),
    );
    fixture.store_root = seed.store_root.take();
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Phone);
    fixture.runtime.publish_roster_entry_startup(peer, entry);
    fixture
        .shared
        .health
        .set_for_peer(peer, "phone", "awaiting_dial");
    fixture
}

fn local_network_sample(reply: &[u8]) -> Value {
    let mut reply: Value = serde_json::from_slice(reply).unwrap();
    // Startup records the real time. Keep the published samples fixed.
    reply["devices"][0]["since_unix_ms"] = json!(1795876000000_i64);
    reply
}

#[tokio::test]
async fn a_proxy_fault_is_listed_as_an_unreachable_account_service() {
    let fixture = local_network_fixture();
    fixture
        .shared
        .health
        .set_rendezvous(crate::runtime::RendezvousHealth::ProxyFault(
            cortexkit_fed_client::internet::Fault::ProxyRefused,
        ));
    let reply: Value = serde_json::from_slice(&devices_read_reply(&fixture).await).unwrap();
    assert_eq!(reply["self"]["rendezvous"], "unreachable");
}

/// The published sample of `self.local_network_name`: the refusal while the
/// program runs in an app, whose name macOS shows in its settings.
#[tokio::test]
async fn devices_local_network_name_vectors_match_production() {
    let fixture = local_network_fixture();
    let health = &fixture.shared.health;
    health.set_app_name_for_test("Connected Devices");
    let allowed = local_network_sample(&devices_read_reply(&fixture).await);
    assert!(allowed["self"].get("local_network_name").is_none());
    health.set_local_network_refused(true);
    let refused = local_network_sample(&devices_read_reply(&fixture).await);
    let mut expected = allowed;
    expected["self"]["local_network"] = json!("refused");
    expected["self"]["local_network_name"] = json!("Connected Devices");
    assert_eq!(refused, expected, "only the two members come");

    let request = json!({"method": crate::DEVICES_READ_OPERATION, "params": {}});
    let cases = json!({"cases": [
        {"name": "refused_as_app", "request": request, "reply": refused},
    ]});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    if let Some(output) = std::env::var_os("DEVICES_LOCAL_NETWORK_NAME_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/devices-local-network-v1.1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

/// The published sample of `self.identity_in_use_elsewhere`: the account service
/// has twice closed this computer's connection because of another one with the same
/// key, and this computer is connected again.
#[tokio::test]
async fn devices_identity_in_use_vectors_match_production() {
    let fixture = local_network_fixture();
    let health = &fixture.shared.health;
    health.set_rendezvous(crate::runtime::RendezvousHealth::Connected);
    health.connection_superseded();
    let once = local_network_sample(&devices_read_reply(&fixture).await);
    assert!(once["self"].get("identity_in_use_elsewhere").is_none());
    health.connection_superseded();
    let twice = local_network_sample(&devices_read_reply(&fixture).await);
    let mut expected = once;
    expected["self"]["identity_in_use_elsewhere"] = json!(true);
    assert_eq!(twice, expected, "only the member comes");

    let request = json!({"method": crate::DEVICES_READ_OPERATION, "params": {}});
    let cases = json!({"cases": [
        {"name": "identity_in_use_elsewhere", "request": request, "reply": twice},
    ]});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    if let Some(output) = std::env::var_os("DEVICES_IDENTITY_IN_USE_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/devices-identity-in-use-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

/// The published samples of `self.local_network`: the production reply while
/// macOS refuses the local network, and after it was allowed. A watch sends
/// the same bodies, so it has no samples of its own.
#[tokio::test]
async fn devices_local_network_vectors_match_production() {
    async fn sample(fixture: &InventoryFixture, notice: Vec<u8>) -> Value {
        assert_eq!(notice, devices_read_reply(fixture).await);
        local_network_sample(&notice)
    }

    let fixture = local_network_fixture();
    let health = Arc::clone(&fixture.shared.health);
    let healthy = health.status();

    health.set_local_network_refused(true);
    let (mut received, ended, task) = start(&fixture, Principal::Direct, request());
    let mut notice = async || {
        tokio::time::timeout(Duration::from_secs(30), received.recv())
            .await
            .expect("each change sends a snapshot")
            .unwrap()
    };
    let refused = sample(&fixture, notice().await).await;
    assert_eq!(refused["self"]["local_network"], "refused");
    assert_eq!(health.status(), healthy, "a refusal doesn't degrade health");
    assert!(health.snapshot().get("local_network").is_none());

    health.set_local_network_refused(false);
    let allowed = sample(&fixture, notice().await).await;
    let mut without = refused.clone();
    without["self"]
        .as_object_mut()
        .unwrap()
        .remove("local_network");
    assert_eq!(allowed, without, "only the member goes away");
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);

    let request = json!({"method": crate::DEVICES_READ_OPERATION, "params": {}});
    let cases = json!({"cases": [
        {"name": "refused", "request": request, "reply": refused},
        {"name": "allowed", "request": request, "reply": allowed},
    ]});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    if let Some(output) = std::env::var_os("DEVICES_LOCAL_NETWORK_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/devices-local-network-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

/// The published sample of a computer's `batch_left_out`. A watch sends the row
/// again when the member comes and when it goes.
#[tokio::test]
async fn devices_batch_left_out_vectors_match_production() {
    let fixture = local_network_fixture();
    let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let mut entry = RosterEntry::local(LocalTrust::Verified, 2);
    entry.device_class = Some(DeviceClass::Computer);
    fixture.runtime.publish_roster_entry_startup(peer, entry);
    pair_in_store(&fixture, peer, "computer");
    fixture.shared.health.set_connected_for_tests(peer);
    let (mut received, ended, task) = start(&fixture, Principal::Direct, request());
    let mut notice = async || {
        let notice = tokio::time::timeout(Duration::from_secs(30), received.recv())
            .await
            .expect("each change sends a snapshot")
            .unwrap();
        let mut notice = local_network_sample(&notice);
        notice["devices"][0]["name"] = json!("Studio computer");
        notice
    };
    let offered = notice().await;
    let hub = fixture.shared.remote_pairing.get().unwrap();
    let session = CancellationToken::new();
    hub.computer_connected(peer, Some(session.clone()));
    let older = notice().await;
    let mut expected = offered.clone();
    expected["devices"][0]["batch_left_out"] = json!("older_version");
    assert_eq!(older, expected, "only the member comes");
    session.cancel();
    assert_eq!(notice().await, offered, "only the member goes away");
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);

    let request = json!({"method": crate::DEVICES_READ_OPERATION, "params": {}});
    let cases = json!({"cases": [
        {"name": "older_version", "request": request, "reply": older},
    ]});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    if let Some(output) = std::env::var_os("DEVICES_BATCH_LEFT_OUT_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/devices-batch-left-out-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

/// Pair the fixture's device in the store too, where the inventory reads the facts of a pairing.
fn pair_in_store(fixture: &InventoryFixture, peer: PublicKey, class: &str) -> i64 {
    let store = &fixture.shared.store;
    let entry = store
        .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    // An upsert never writes the class; only a pairing does.
    let path = fixture.store_root.as_ref().unwrap().join("store.db");
    crate::store::roster_cli_set_class(&path, peer, entry.roster_version, None, class).unwrap();
    store.roster_ceremony_counter(peer).unwrap().unwrap()
}

#[tokio::test]
async fn devices_lets_us_add_vectors_match_production() {
    use fed_core::approval_key::{OwnAppOutcome, OwnAppRefusal};
    use fed_core::frame::LetsYouAdd;
    let fixture = local_network_fixture();
    let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let counter = pair_in_store(&fixture, peer, "computer")
        .try_into()
        .unwrap();
    let mut entry = RosterEntry::local(LocalTrust::Verified, 2);
    entry.device_class = Some(DeviceClass::Computer);
    fixture.runtime.publish_roster_entry_startup(peer, entry);
    let health = &fixture.shared.health;
    let announce = |classes| {
        health.set_pairing_announcement_for_tests(peer, counter, classes, false);
    };
    let all = Some(LetsYouAdd {
        app: true,
        computer: true,
        phone: true,
    });
    let sample = async || {
        let mut reply = local_network_sample(&devices_read_reply(&fixture).await);
        reply["devices"][0]["name"] = json!("Studio computer");
        reply
    };

    announce(all);
    let known = sample().await;
    assert_eq!(
        known["devices"][0]["lets_us_add"],
        json!(["app", "computer", "phone"])
    );
    health.set_for_peer(peer, "Studio computer", "away");
    assert_eq!(
        sample().await["devices"][0]["lets_us_add"],
        known["devices"][0]["lets_us_add"]
    );
    announce(Some(LetsYouAdd::default()));
    let empty = sample().await;
    assert_eq!(empty["devices"][0]["lets_us_add"], json!([]));
    announce(None);
    let unknown = sample().await;
    assert!(unknown["devices"][0].get("lets_us_add").is_none());
    assert!(unknown["devices"][0].get("our_app").is_none());

    announce(all);
    health.set_for_peer(peer, "Studio computer", "unpaired");
    assert!(sample().await["devices"][0].get("lets_us_add").is_none());

    let report = health
        .set_pairing_announcement_for_tests(peer, counter, all, true)
        .unwrap();
    let app_sample = async || {
        let mut reply = sample().await;
        reply["devices"][0]["name"] = json!("Workshop computer");
        reply
    };
    let first = [1; 32];
    let successor = [2; 32];
    let first_key = "a1".repeat(32);
    let next_key = "b2".repeat(32);
    let unknown_app = app_sample().await;
    assert!(unknown_app["devices"][0].get("our_app").is_none());
    report.offer_for_tests(first, Some(first_key.clone())).await;
    report.answer_for_tests(first, OwnAppOutcome::Kept).await;
    let kept = app_sample().await;
    assert_eq!(
        kept["devices"][0]["our_app"],
        json!({
            "state": "kept", "approval_key_fingerprint": first_key,
        })
    );
    health.set_for_peer(peer, "Workshop computer", "away");
    assert_eq!(
        app_sample().await["devices"][0]["our_app"],
        kept["devices"][0]["our_app"]
    );
    let report = health
        .set_pairing_announcement_for_tests(peer, counter, all, true)
        .unwrap();
    assert_eq!(
        app_sample().await["devices"][0]["our_app"],
        kept["devices"][0]["our_app"]
    );

    report.offer_for_tests(first, Some(first_key.clone())).await;
    assert!(app_sample().await["devices"][0].get("our_app").is_none());
    report.offer_for_tests(successor, Some(first_key)).await;
    report
        .offer_for_tests(successor, Some(next_key.clone()))
        .await;
    assert!(app_sample().await["devices"][0].get("our_app").is_none());
    report.answer_for_tests(first, OwnAppOutcome::Kept).await;
    report
        .answer_for_tests(successor, OwnAppOutcome::Kept)
        .await;
    assert!(app_sample().await["devices"][0].get("our_app").is_none());
    let not_allowed = OwnAppOutcome::Refused(OwnAppRefusal::NotAllowed);
    report.answer_for_tests(successor, not_allowed).await;
    let refused = app_sample().await;
    assert_eq!(
        refused["devices"][0]["our_app"],
        json!({
            "state": "refused", "approval_key_fingerprint": next_key,
        })
    );
    report
        .answer_for_tests(successor, OwnAppOutcome::Kept)
        .await;
    assert_eq!(app_sample().await["devices"][0]["our_app"]["state"], "kept");
    report
        .answer_for_tests(successor, OwnAppOutcome::Refused(OwnAppRefusal::BadKey))
        .await;
    assert_eq!(
        app_sample().await["devices"][0]["our_app"],
        refused["devices"][0]["our_app"]
    );

    report.offer_for_tests(successor, None).await;
    report.answer_for_tests(successor, not_allowed).await;
    assert!(app_sample().await["devices"][0].get("our_app").is_none());
    report.offer_for_tests(successor, None).await;
    report
        .answer_for_tests(successor, OwnAppOutcome::None)
        .await;
    let none = app_sample().await;
    assert_eq!(none["devices"][0]["our_app"], json!({"state": "none"}));

    let db =
        rusqlite::Connection::open(fixture.store_root.as_ref().unwrap().join("store.db")).unwrap();
    db.execute(
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
    )
    .unwrap();
    assert!(sample().await["devices"][0].get("lets_us_add").is_none());
    assert!(app_sample().await["devices"][0].get("our_app").is_none());
    let new_pairing = health
        .set_pairing_announcement_for_tests(peer, counter + 1, all, true)
        .unwrap();
    assert!(app_sample().await["devices"][0].get("our_app").is_none());
    new_pairing.offer_for_tests(successor, None).await;
    new_pairing
        .answer_for_tests(successor, OwnAppOutcome::None)
        .await;
    assert_eq!(
        app_sample().await["devices"][0]["our_app"],
        json!({"state": "none"})
    );
    health.set_for_peer(peer, "Workshop computer", "unpaired");
    assert!(app_sample().await["devices"][0].get("our_app").is_none());

    let request = json!({"method": crate::DEVICES_READ_OPERATION, "params": {}});
    let cases = json!({"cases": [
        {"name": "known", "request": request, "reply": known},
        {"name": "empty", "request": request, "reply": empty},
        {"name": "unknown", "request": request, "reply": unknown},
        {"name": "our_app_kept", "request": request, "reply": kept},
        {"name": "our_app_refused", "request": request, "reply": refused},
        {"name": "our_app_none", "request": request, "reply": none},
        {"name": "our_app_unknown", "request": request, "reply": unknown_app},
    ]});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    if let Some(output) = std::env::var_os("DEVICES_LETS_US_ADD_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/devices-lets-us-add-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

/// The published samples of a device's row with and without `app_version`. The
/// watch sends the same bodies, and one more when only the version changes.
#[tokio::test]
async fn app_version_row_vectors_match_production() {
    const SEEN_MS: u64 = 1_795_876_800_000;
    let fixture = local_network_fixture();
    let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let counter = pair_in_store(&fixture, peer, "phone");
    let record = |build: &str, seen_ms| {
        let named = fed_core::app_version::AppVersion::new("1.1", build).unwrap();
        let store = &fixture.shared.store;
        store.record_app_version(peer, counter, &named, seen_ms)
    };
    let (mut received, ended, task) = start(&fixture, Principal::Direct, request());
    let mut notice = async || {
        tokio::time::timeout(Duration::from_secs(30), received.recv())
            .await
            .expect("each change sends a snapshot")
            .unwrap()
    };

    let unknown = notice().await;
    assert_eq!(unknown, devices_read_reply(&fixture).await);
    let unknown = local_network_sample(&unknown);
    assert!(unknown["devices"][0].get("app_version").is_none());

    assert!(record("553", SEEN_MS).unwrap());
    let known = notice().await;
    assert_eq!(known, devices_read_reply(&fixture).await);
    let known = local_network_sample(&known);
    let mut expected = unknown.clone();
    expected["devices"][0]["app_version"] =
        json!({"version": "1.1", "build": "553", "seen_ms": SEEN_MS});
    assert_eq!(known, expected, "only the member comes");

    assert!(record("554", SEEN_MS + 1).unwrap());
    let updated: Value = serde_json::from_slice(&notice().await).unwrap();
    assert_eq!(updated["devices"][0]["app_version"]["build"], "554");
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);

    let request = json!({"method": crate::DEVICES_READ_OPERATION, "params": {}});
    let cases = json!({"cases": [
        {"name": "known", "request": request, "reply": known},
        {"name": "unknown", "request": request, "reply": unknown},
    ]});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    if let Some(output) = std::env::var_os("APP_VERSION_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("devices-read.json"), bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/app-version-v1/devices-read.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

/// This computer was removed from its account and joined it again. The other computers saw the
/// removal, so they refuse the old pairing, although its row here is still verified. A phone may
/// not have ended it. The published sample is the row of such a computer.
#[tokio::test]
async fn a_computer_that_returned_names_the_ones_to_be_paired_again() {
    let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("home", [7; 32]).pin();
    for class in [DeviceClass::Computer, DeviceClass::Phone] {
        let fixture = local_network_fixture();
        let mut entry = RosterEntry::local(LocalTrust::Verified, 2);
        entry.device_class = Some(class);
        fixture.runtime.publish_roster_entry_startup(peer, entry);
        pair_in_store(&fixture, peer, class.as_str());
        let store = &fixture.shared.store;
        let join = || {
            store
                .set_sign_in_fields(&[
                    ("account_signing_key", json!(pin)),
                    ("account_id", json!("home")),
                ])
                .unwrap();
            store.qr_select_vault_credential(true, 1).unwrap();
            let binding = store.qr_account_binding().unwrap();
            store
                .rdv_apply_authoritative_registry_snapshot_bound(
                    &[(peer, &[][..], Some(1), Some("enrollment"), false)],
                    1,
                    &[(peer, "macos")],
                    &[(peer, "Studio computer")],
                    binding.as_deref(),
                    &[],
                )
                .unwrap();
        };
        let read = async || {
            let mut reply = local_network_sample(&devices_read_reply(&fixture).await);
            reply["devices"][0]["name"] = json!("Studio computer");
            // It has samples of its own.
            reply["self"].as_object_mut().unwrap().remove("catching_up");
            if reply["devices"][0]["away_since_ms"].is_u64() {
                reply["devices"][0]["away_since_ms"] = json!(1795876000000_i64);
            }
            reply
        };
        join();
        let before = read().await;
        assert_eq!(before["devices"][0]["trust"], "verified");
        store.record_removed_computer("home", 1).unwrap();
        join();
        let returned = read().await;
        let mut expected = before;
        if class == DeviceClass::Computer {
            expected["devices"][0]["trust"] = json!("suspended");
        }
        assert_eq!(returned, expected, "{class:?}");
        fixture.shared.health.set_connected_for_tests(peer);
        assert_eq!(
            read().await["devices"][0]["trust"],
            "verified",
            "a session shows that the pairing still works"
        );
        if class != DeviceClass::Computer {
            continue;
        }

        let request = json!({"method": crate::DEVICES_READ_OPERATION, "params": {}});
        let cases = json!({"cases": [
            {"name": "needs_pairing_again", "request": request, "reply": returned},
        ]});
        let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
        if let Some(output) = std::env::var_os("DEVICES_COMPUTER_RETURNED_VECTOR_OUTPUT") {
            let output = std::path::PathBuf::from(output);
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(output.join("cases.json"), bytes).unwrap();
        } else {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/devices-computer-returned-v1/cases.json");
            assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
        }
    }
}
