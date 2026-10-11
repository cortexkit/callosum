#![forbid(unsafe_code)]
//! Serving-side drain against one real daemon: `supervisor.restart` of
//! callosum while a peer's mutating call is executing. Run with:
//! `cargo test -p fed-module --test it -- serving_drain_e2e:: --ignored --nocapture`
//!
//! Before the daemon stops a module it sends `module.draining`. Callosum then
//! refuses every new peer call with a zero-dispatch `fed_busy`, and reports
//! the admitted mutating calls still running in its `ledgered_in_flight`
//! health gauge, which its manifest declares as a `Busy` self-signal. The
//! daemon's drain waits for that gauge to read 0, so the held call finishes,
//! records its outcome and reaches the peer before callosum is restarted.
//!
//! Every wait here is on observable state -- the fixture's journal, a line in
//! callosum's log, a frame on the wire, a push from the daemon, the
//! supervisor's census -- never a bare sleep standing in for an event.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use crate::common::{
    conformance::{
        effects::{
            dial_effects, effect, effects_hello, error_code, pump_until, send_modeflip,
            terminal_for, CALL_DEADLINE_MS,
        },
        serving::{tool_call, DISPATCH_KIND, STUB_RESULT},
    },
    conformance_peer::{ConformancePeer, ReadOutcome},
    connect_consumer, control_rpc, modeflip,
    serving_peer::{start_serving_peer_rig_with_callosum_settings, ServingPeerRig},
    stub_event_count, wait_for_callosum_listener, DaemonRig,
};
use fed_core::frame::{CallFrameKind, CallSurface, EffectStatusKind, FedFrame, FedHeader};
use serde_json::{json, Value};
use subc_protocol::{
    manifest::ExecutionMode, BindIdentity, Flags, FrameType, Priority, RouteTarget,
};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, time::Instant};

use crate::common::conformance::serving::{READ_TIMEOUT, SETUP_TIMEOUT};

const INCARNATION: &str = "d7d7d7d7-d7d7-47d7-87d7-d7d7d7d7d7d7";

/// The daemon's drain ceiling for callosum. The held call is released a few
/// seconds into the drain at most, so a drain that ends on the gauge ends far
/// inside this, and one that runs to the ceiling is caught by the timing check.
const DRAIN_BUDGET: Duration = Duration::from_secs(20);

/// The line callosum logs once when the daemon's drain notice closes its
/// serving admission (see `on_draining` in main.rs).
const DRAIN_NOTICE_LINE: &str = "drain notice from the daemon";

/// Every fleet-log segment callosum wrote under `data_home`, concatenated in
/// name (so date) order. The logger writes each line synchronously, so a line
/// is readable as soon as the call that logged it returns.
fn callosum_log(data_home: &Path) -> String {
    fn visit(path: &Path, found: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                visit(&path, found);
            } else if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("callosum.") && name.ends_with(".log"))
            {
                found.push(path);
            }
        }
    }
    let mut segments = Vec::new();
    visit(data_home, &mut segments);
    segments.sort_by_key(|path| path.file_name().map(|name| name.to_os_string()));
    segments
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .collect()
}

/// A control connection to the rig's daemon for supervisor reads.
struct Supervisor {
    stream: TcpStream,
    corr: u64,
}

impl Supervisor {
    async fn connect(daemon: &DaemonRig) -> Self {
        Self {
            stream: connect_consumer(&daemon.connection_file).await,
            corr: 50_000,
        }
    }

    async fn rpc(&mut self, body: Value) -> Value {
        self.corr += 1;
        let frame = control_rpc(&mut self.stream, self.corr, body.clone(), READ_TIMEOUT).await;
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "{body} failed: {}",
            String::from_utf8_lossy(&frame.body)
        );
        serde_json::from_slice(&frame.body).unwrap()
    }

    /// The pid of callosum's live process, from the supervisor's spawn census.
    async fn callosum_pid(&mut self) -> Option<u64> {
        let snapshot = self.rpc(json!({ "op": "supervisor.spawn_snapshot" })).await;
        snapshot["live"]
            .as_array()?
            .iter()
            .find(|spawn| spawn["module_id"] == "callosum")
            .and_then(|spawn| spawn["pid"].as_u64())
    }

    /// Wait for a registered callosum process other than `previous`.
    async fn wait_for_replacement(&mut self, previous: u64) -> u64 {
        let deadline = Instant::now() + SETUP_TIMEOUT;
        loop {
            if let Some(pid) = self.callosum_pid().await {
                let list = self.rpc(json!({ "op": "supervisor.list" })).await;
                let live = list["modules"].as_array().is_some_and(|modules| {
                    modules
                        .iter()
                        .any(|module| module["module_id"] == "callosum" && module["live"] == true)
                });
                if pid != previous && live && self.callosum_pid().await == Some(pid) {
                    return pid;
                }
            }
            assert!(
                Instant::now() < deadline,
                "callosum was not restarted within {SETUP_TIMEOUT:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Open a route to callosum's management surface on a consumer connection of
/// its own. The daemon tells the holders of a module's routes how its drain
/// ended (`route.closed`, with `drained`), so this route is how the test
/// hears it.
async fn watch_callosum_routes(daemon: &DaemonRig) -> TcpStream {
    let mut stream = connect_consumer(&daemon.connection_file).await;
    let project_root = crate::common::unique_temp_dir("fed-e2e-drain-watch");
    std::fs::create_dir_all(&project_root).unwrap();
    let identity = BindIdentity::new(project_root, "fed-e2e".to_string(), "drain-watch");
    let target = RouteTarget::ManagementSurface {
        module_id: "callosum".to_string(),
    };
    let frame = control_rpc(
        &mut stream,
        1,
        json!({ "op": "route.open", "target": target, "identity": identity }),
        READ_TIMEOUT,
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "route.open to callosum failed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    stream
}

/// The `route.closed` push for callosum on `stream`, and when it was read.
async fn route_closed(stream: &mut TcpStream) -> (Value, Instant) {
    let deadline = Instant::now() + DRAIN_BUDGET + SETUP_TIMEOUT;
    loop {
        let frame = tokio::time::timeout_at(deadline, read_frame(stream))
            .await
            .expect("no route.closed push for callosum")
            .expect("read a control frame")
            .expect("daemon closed the route-watch connection");
        if frame.header.channel != 0 {
            continue;
        }
        let Ok(body) = serde_json::from_slice::<Value>(&frame.body) else {
            continue;
        };
        if body["op"] == "route.closed" && body["module_id"] == "callosum" {
            return (body, Instant::now());
        }
    }
}

/// Ask the daemon to restart callosum, the same request `ck module restart
/// callosum` sends. Its answer may wait on the drain, which this test holds
/// open, so it runs on its own task and the test reads its result at the end.
fn restart_callosum(daemon: &DaemonRig) -> tokio::task::JoinHandle<Value> {
    let connection_file = daemon.connection_file.clone();
    tokio::spawn(async move {
        let mut stream = connect_consumer(&connection_file).await;
        let request = subc_protocol::frame::Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            7,
            serde_json::to_vec(&json!({ "op": "supervisor.restart", "module_id": "callosum" }))
                .unwrap(),
        )
        .unwrap();
        write_frame(&mut stream, &request).await.unwrap();
        loop {
            let frame = tokio::time::timeout(DRAIN_BUDGET + SETUP_TIMEOUT, read_frame(&mut stream))
                .await
                .expect("supervisor.restart was never answered")
                .unwrap()
                .expect("daemon closed the restart connection");
            if frame.header.channel == 0 && frame.header.corr == 7 {
                assert_eq!(
                    frame.header.ty,
                    FrameType::Response,
                    "supervisor.restart failed: {}",
                    String::from_utf8_lossy(&frame.body)
                );
                return serde_json::from_slice(&frame.body).unwrap_or(Value::Null);
            }
        }
    })
}

/// Read until the `effect_status_result` for `seq`, keeping every frame read.
async fn status_for(peer: &mut ConformancePeer, log: &mut Vec<FedFrame>, seq: u64) -> FedFrame {
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                log.push((*frame).clone());
                if let FedHeader::EffectStatusResult { effect, .. } = &frame.header {
                    if effect.seq == seq {
                        return *frame;
                    }
                }
            }
            other => panic!("expected an effect_status_result for seq {seq}, read {other:?}"),
        }
    }
}

fn status_kind(frame: &FedFrame) -> EffectStatusKind {
    match &frame.header {
        FedHeader::EffectStatusResult { status, .. } => *status,
        other => panic!("not an effect_status_result: {other:?}"),
    }
}

async fn drain_rig() -> (ServingPeerRig, modeflip::Registration) {
    let rig = start_serving_peer_rig_with_callosum_settings(
        vec![
            json!({"module": "stub", "tool": "stub_echo"}),
            json!({"module": "modeflip", "tool": "write"}),
        ],
        json!({
            "FAKE_AFT_TOOLS": "stub_echo,stub_hidden",
            "FAKE_AFT_TOOLCALL_RESULT": STUB_RESULT
        }),
        json!({}),
        json!({
            "drain_timeout_ms": DRAIN_BUDGET.as_millis() as u64,
            // The drain re-probes health on this cadence, so the wait ends
            // soon after the gauge falls.
            "health": { "cadence_ms": 200, "deadline_ms": 1000 },
        }),
        SETUP_TIMEOUT,
        READ_TIMEOUT,
    )
    .await;
    // Pure in the local catalog: the serving side ledgers by the caller's
    // declaration, so `mutating:true` calls to it are ledgered.
    let registration = modeflip::register(
        &rig.daemon.as_ref().expect("serving daemon").connection_file,
        ExecutionMode::Pure,
        true,
    )
    .await;
    (rig, registration)
}

/// A restart that lands while a peer's mutating call is executing drains
/// cleanly: the held call finishes and records, calls that arrive after the
/// notice are refused without dispatch, and the daemon reports the drain as
/// `drained: true` well before its ceiling.
///
/// MUTATIONS: skipping the drain check at the execution-slot step lets the
/// post-notice calls dispatch (the refusal asserts fail); dropping the `Busy`
/// declaration or reporting the gauge as 0 lets the drain end at the notice,
/// so callosum is stopped with the call still held and the peer never gets its
/// terminal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn a_restart_drains_a_held_mutating_call_and_refuses_new_calls() {
    let (mut rig, fixture) = drain_rig().await;
    let daemon = rig.daemon.as_ref().expect("serving daemon");
    let data_home = daemon.rig.join("data");
    let journal = &fixture.journal;
    let mut supervisor = Supervisor::connect(daemon).await;
    let original_pid = supervisor
        .callosum_pid()
        .await
        .expect("callosum is running");
    let mut route_watch = watch_callosum_routes(daemon).await;

    let mut peer = dial_effects(&rig, effects_hello(INCARNATION, 16 * 1024 * 1024)).await;
    let mut log = Vec::new();

    // Hold one mutating call in the fixture.
    send_modeflip(&mut peer, INCARNATION, 1, true, CALL_DEADLINE_MS).await;
    pump_until(
        &mut peer,
        &mut log,
        "the mutating call to enter the fixture",
        || journal.counts() == (1, 0),
    )
    .await;
    let stub_dispatches = stub_event_count(&rig.stub_events, DISPATCH_KIND);
    assert!(
        !callosum_log(&data_home).contains(DRAIN_NOTICE_LINE),
        "no drain notice before the restart"
    );

    let restart_sent = Instant::now();
    let restart = restart_callosum(daemon);
    pump_until(
        &mut peer,
        &mut log,
        "callosum to log the drain notice",
        || callosum_log(&data_home).contains(DRAIN_NOTICE_LINE),
    )
    .await;

    // After the notice: a new mutating call and a new pure call are refused
    // with the zero-dispatch `fed_busy`, and neither reaches a module.
    send_modeflip(&mut peer, INCARNATION, 2, true, CALL_DEADLINE_MS).await;
    let refused_mutating = terminal_for(&mut peer, &mut log, &effect(INCARNATION, 2), false).await;
    assert_eq!(
        error_code(&refused_mutating).as_deref(),
        Some("fed_busy"),
        "a mutating call after the notice: {refused_mutating:?} {}",
        String::from_utf8_lossy(&refused_mutating.body)
    );
    peer.call(
        3,
        "stub",
        Some(&CallSurface::Tool),
        Some(false),
        None,
        CALL_DEADLINE_MS,
        &tool_call("stub_echo"),
    )
    .await;
    let refused_pure = terminal_for(&mut peer, &mut log, &effect(INCARNATION, 3), false).await;
    assert_eq!(
        error_code(&refused_pure).as_deref(),
        Some("fed_busy"),
        "a pure call after the notice: {refused_pure:?} {}",
        String::from_utf8_lossy(&refused_pure.body)
    );
    assert_eq!(
        journal.counts(),
        (1, 0),
        "only the held call ever entered the fixture"
    );
    assert_eq!(
        stub_event_count(&rig.stub_events, DISPATCH_KIND),
        stub_dispatches,
        "the refused pure call must not reach the stub"
    );

    // Read-only traffic is still answered during the drain: the held effect
    // is admitted but not yet recorded.
    peer.effect_status(1).await;
    let during = status_for(&mut peer, &mut log, 1).await;
    assert_eq!(
        status_kind(&during),
        EffectStatusKind::NotFound,
        "the held effect is not recorded yet: {during:?}"
    );

    // Release the held call inside the drain budget. The daemon counts only
    // requests it forwarded TO callosum, and the held call runs the other way
    // (callosum called the fixture on the peer's behalf), so only the Busy
    // gauge can have kept callosum's drain open until now.
    let released_at = Instant::now();
    assert!(
        released_at < restart_sent + DRAIN_BUDGET,
        "the release must come before the drain deadline"
    );
    journal.release();
    let held = terminal_for(&mut peer, &mut log, &effect(INCARNATION, 1), false).await;
    assert!(
        matches!(
            held.header,
            FedHeader::CallFrame {
                kind: CallFrameKind::Response,
                ..
            }
        ) && held.body == b"mode-flip-ok",
        "the held call must return its real terminal: {:?} {}",
        held.header,
        String::from_utf8_lossy(&held.body)
    );

    let (closed, closed_at) = route_closed(&mut route_watch).await;
    assert_eq!(closed["reason"], "restart", "{closed}");
    assert_eq!(
        closed["drained"], true,
        "the drain must end on the gauge reading zero, not be forced: {closed}"
    );
    assert!(
        closed_at >= released_at,
        "the drain must not end before the held call was released: {closed}"
    );
    assert!(
        closed_at < restart_sent + DRAIN_BUDGET - Duration::from_secs(5),
        "the drain ran toward its ceiling instead of ending on the gauge: {:?}",
        closed_at - restart_sent
    );
    restart.await.expect("restart task");

    // The replacement callosum process reads the same on-disk serving ledger.
    // Its effect_status answers show the held call settled `recorded` and the
    // refused call left no row.
    supervisor.wait_for_replacement(original_pid).await;
    rig.listen_addr = wait_for_callosum_listener(daemon, SETUP_TIMEOUT).await;
    let mut successor = dial_effects(&rig, effects_hello(INCARNATION, 16 * 1024 * 1024)).await;
    let mut successor_log = Vec::new();
    successor.effect_status(1).await;
    let recorded = status_for(&mut successor, &mut successor_log, 1).await;
    assert_eq!(
        status_kind(&recorded),
        EffectStatusKind::Recorded,
        "the held call must settle recorded: {recorded:?}"
    );
    assert_eq!(recorded.body, b"mode-flip-ok");
    successor.effect_status(2).await;
    let refused = status_for(&mut successor, &mut successor_log, 2).await;
    assert!(
        matches!(
            refused.header,
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ledger_complete: true,
                ..
            }
        ),
        "the refused call must stay provably never executed: {refused:?}"
    );
}
