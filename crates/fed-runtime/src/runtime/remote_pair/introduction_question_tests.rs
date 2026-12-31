use super::*;
use crate::{
    cpair_runtime::CpairConfig,
    store::{
        introduce_test_support::{key, machine, Rig},
        PairingAllows,
    },
    subc::{
        scripted_daemon::{self, reply, ScriptedDaemon, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH},
        ConsumerDispatchShared,
    },
};
use std::sync::{Mutex, OnceLock};
use subc_client_rs::{BindDecision, ModuleHandler, RouteBindRequest, SubcModuleError};
use subc_protocol::{
    session::{OperatorConfirmKind, OperatorConfirmRequest},
    Frame, FrameType,
};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, task::JoinHandle, time::timeout};

const WAIT: Duration = Duration::from_secs(30);

struct Handler {
    hub: Arc<RemotePairHub>,
    handle: Arc<OnceLock<ModuleHandle>>,
    caller: Mutex<Option<Principal>>,
}

#[async_trait::async_trait]
impl ModuleHandler for Handler {
    async fn on_bind(&self, req: &RouteBindRequest) -> BindDecision {
        *self.caller.lock().unwrap() = req.principal.clone();
        BindDecision::accept()
    }

    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let caller = self.caller.lock().unwrap().clone();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["method"], OPERATION);
        handle(
            Some(&self.hub),
            caller.as_ref(),
            &body["params"],
            self.handle.get(),
            &ctx,
        )
        .await
    }
}

pub(crate) struct Service {
    stream: TcpStream,
    module: JoinHandle<Result<(), SubcModuleError>>,
    consumer: Arc<ConsumerDispatchShared>,
    daemon: ScriptedDaemon,
    _rig: Option<Rig>,
}

impl Service {
    async fn start() -> Self {
        let rig = Rig::new(&[key(0x21), key(0x22)]);
        for byte in [0x21, 0x22] {
            rig.pair_by_code(
                key(byte),
                &machine(byte),
                PairingAllows {
                    remote_pairing: false,
                    introductions: false,
                },
            );
        }
        let hub = RemotePairHub::new(Arc::clone(&rig.fixture.store));
        hub.configure(CpairConfig {
            keypair: Arc::clone(&rig.fixture.local),
            relay_control: None,
            shutdown: Default::default(),
        });
        let (consumer, daemon) = scripted_daemon::start("introduction-question").await;
        let root = rig.fixture.path.parent().unwrap();
        let mut service = Self::serving(root, hub, consumer, daemon).await;
        service._rig = Some(rig);
        service
    }

    pub(crate) async fn serving(
        root: &std::path::Path,
        hub: Arc<RemotePairHub>,
        consumer: Arc<ConsumerDispatchShared>,
        daemon: ScriptedDaemon,
    ) -> Self {
        let handle = Arc::new(OnceLock::new());
        let handler = Handler {
            hub,
            handle: handle.clone(),
            caller: Mutex::new(None),
        };
        let (sdk, serve, stream) =
            scripted_daemon::register_module(root, handler, &["operator.confirm"], &[]).await;
        assert!(handle.set(sdk).is_ok());
        Self {
            stream,
            module: tokio::spawn(serve),
            consumer,
            daemon,
            _rig: None,
        }
    }

    pub(crate) async fn bind_reserved(&mut self) {
        let principal = Principal::Reserved {
            module_id: "callosum".into(),
        };
        self.bind(serde_json::to_value(principal).unwrap()).await;
    }

    pub(crate) async fn accept_owned_route(&mut self) {
        let frame = self.daemon.next_of(FrameType::Request).await;
        assert_eq!(frame.header.channel, 0);
        let open: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(open["op"], "route.open");
        assert_eq!(
            open["identity"],
            serde_json::to_value(own_key_bind_identity()).unwrap()
        );
        assert_eq!(
            open["target"],
            json!({"kind":"management_surface", "module_id":"callosum"})
        );
        self.bind_reserved().await;
        let bound = subc_control::ClientControlResponse::RouteOpen {
            route_channel: FIRST_ROUTE_CHANNEL,
            route_epoch: ROUTE_EPOCH,
            request_window: None,
            watch_window: None,
        };
        self.daemon.send(reply(
            FrameType::Response,
            0,
            0,
            frame.header.corr,
            serde_json::to_vec(&bound).unwrap(),
        ));
    }

    async fn bind(&mut self, principal: Value) {
        self.send(
            FrameType::Request,
            0,
            0,
            1,
            json!({
                "op":"route.bind", "route_channel":FIRST_ROUTE_CHANNEL, "epoch":ROUTE_EPOCH,
                "target":{"kind":"management_surface", "module_id":"callosum"},
                "identity":own_key_bind_identity(), "principal":principal,
            }),
        )
        .await;
        let bound = self.next().await;
        assert_eq!(
            (bound.header.ty, bound.header.channel, bound.header.corr),
            (FrameType::Response, 0, 1)
        );
    }

    pub(crate) async fn send(
        &mut self,
        ty: FrameType,
        channel: u16,
        epoch: u32,
        corr: u64,
        body: Value,
    ) {
        let body = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        };
        write_frame(&mut self.stream, &reply(ty, channel, epoch, corr, body))
            .await
            .unwrap();
    }

    async fn next(&mut self) -> Frame {
        timeout(WAIT, read_frame(&mut self.stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }

    async fn start_call(&mut self) -> JoinHandle<Result<(), &'static str>> {
        let consumer = Arc::clone(&self.consumer);
        let call = tokio::spawn(async move { ask(consumer.as_ref(), key(0x21), key(0x22)).await });
        self.relay_question([key(0x21), key(0x22)]).await;
        call
    }

    pub(crate) async fn relay_question(&mut self, [left, right]: [PublicKey; 2]) {
        let request = self.daemon.next_of(FrameType::Request).await;
        assert_eq!(
            (request.header.channel, request.header.epoch),
            (FIRST_ROUTE_CHANNEL, ROUTE_EPOCH)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({
                "method": OPERATION, "params": {"left": left.to_hex(), "right": right.to_hex()},
            })
        );
        write_frame(&mut self.stream, &request).await.unwrap();
    }

    pub(crate) async fn question(&mut self) -> (u64, OperatorConfirmRequest) {
        let frame = self.next().await;
        assert_eq!(
            (frame.header.ty, frame.header.channel),
            (FrameType::Request, 0)
        );
        let confirm: OperatorConfirmRequest = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            (confirm.route_channel, confirm.route_epoch),
            (FIRST_ROUTE_CHANNEL, ROUTE_EPOCH)
        );
        assert_eq!(confirm.kind, Some(OperatorConfirmKind::Enrollment));
        assert_eq!(confirm.operation, None);
        assert_eq!(confirm.approver_pairing, None);
        assert_eq!(confirm.approver_key, None);
        (frame.header.corr, confirm)
    }

    async fn confirm(&mut self) -> u64 {
        let (corr, confirm) = self.question().await;
        assert_eq!(confirm.summary, "Pair \"computer 21\" and \"computer 22\" with each other? This computer then vouches for each of them. They share like computers you pair by hand.");
        corr
    }

    pub(crate) async fn answer(&mut self, corr: u64, response: FrameType, body: Value) {
        self.send(response, 0, 0, corr, body).await;
        let answer = self.next().await;
        assert_eq!(
            (answer.header.ty, answer.header.channel),
            (FrameType::Response, FIRST_ROUTE_CHANNEL)
        );
        self.daemon.send(answer);
    }

    pub(crate) async fn withdrawal(&mut self, corr: u64) {
        let cancel = self.daemon.next_of(FrameType::Cancel).await;
        assert_eq!(cancel.header.channel, FIRST_ROUTE_CHANNEL);
        write_frame(&mut self.stream, &cancel).await.unwrap();
        let withdrawn = self.next().await;
        assert_eq!(
            (
                withdrawn.header.ty,
                withdrawn.header.channel,
                withdrawn.header.epoch,
                withdrawn.header.corr
            ),
            (FrameType::Cancel, 0, 0, corr),
            "the service must withdraw the same operator question",
        );
    }

    pub(crate) async fn stop(self) {
        drop(self.stream);
        timeout(WAIT, self.module).await.unwrap().unwrap().unwrap();
    }
}

fn service_unavailable(reason: &str) -> Value {
    json!({"code":"operator_presence_unavailable", "message":"private service message", "detail":{"reason":reason}})
}

#[tokio::test]
async fn local_route_asks_enrollment_and_only_service_yes_counts() {
    let mut service = Service::start().await;
    let owner = Principal::Reserved {
        module_id: "callosum".into(),
    };
    service.bind(serde_json::to_value(owner).unwrap()).await;
    for (response, body, expected) in [
        (
            FrameType::Response,
            json!({"op":"operator.confirm", "outcome":"confirmed"}),
            Ok(()),
        ),
        (
            FrameType::Error,
            json!({"code":"operator_declined", "message":"no", "detail":{"reason":"person"}}),
            Err("the introduction was declined"),
        ),
        (
            FrameType::Error,
            service_unavailable("timeout"),
            Err("nobody answered the introduction question in time"),
        ),
        (
            FrameType::Error,
            service_unavailable("busy"),
            Err("this computer could not ask the introduction question"),
        ),
        (
            FrameType::Error,
            json!({"code":"operator_declined", "message":"not asked", "detail":{"reason":"backoff", "retry_after_ms":1000}}),
            Err("this computer held back the introduction question"),
        ),
        (
            FrameType::Error,
            service_unavailable("unsupported_platform"),
            Err("this computer could not ask the introduction question"),
        ),
        (
            FrameType::Error,
            service_unavailable("app_only"),
            Err("this computer's safety level allows this change only from the Alfonso app"),
        ),
    ] {
        let call = service.start_call().await;
        let corr = service.confirm().await;
        assert!(!call.is_finished(), "the question still needs an answer");
        service.answer(corr, response, body).await;
        assert_eq!(timeout(WAIT, call).await.unwrap().unwrap(), expected);
    }
    service.stop().await;
}

#[tokio::test]
async fn dropping_the_local_call_withdraws_its_operator_question() {
    let mut service = Service::start().await;
    let owner = Principal::Reserved {
        module_id: "callosum".into(),
    };
    service.bind(serde_json::to_value(owner).unwrap()).await;
    let call = service.start_call().await;
    let corr = service.confirm().await;
    call.abort();
    assert!(timeout(WAIT, call)
        .await
        .unwrap()
        .unwrap_err()
        .is_cancelled());
    service.withdrawal(corr).await;
    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_introduction_question_expires_and_counts_time_asleep() {
    use std::future::pending;
    let start = tokio::time::Instant::now();
    assert_eq!(
        wait_for_answer(pending::<Result<(), OperatorConfirmError>>(), pending()).await,
        Answer::TimedOut
    );
    assert_eq!(start.elapsed(), Duration::from_secs(300));
    let clock = crate::runtime::wake::TurnedClock::new();
    for (seconds, expected) in [(299, Answer::Yes), (300, Answer::TimedOut)] {
        let answer = wait_for_answer(
            async {
                clock.sleep(seconds);
                Ok(())
            },
            pending(),
        )
        .await;
        assert_eq!(answer, expected, "after {seconds} seconds asleep");
    }
}
