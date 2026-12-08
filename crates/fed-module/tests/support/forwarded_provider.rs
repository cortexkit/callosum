//! Daemon-supervised targets for federation tests, never built for release.
#![forbid(unsafe_code)]

mod forwarded_provider_wire;

use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Mutex, time::Duration};

use forwarded_provider_wire::{
    Event, Reply, Request, CLASS, CONTROL_ENV, LEAF, MODEFLIP, MODULE_ENV, ROUTE_RECORDER,
    TOKEN_ENV,
};
use serde_json::{json, Value};
use subc_client_rs::{
    serve_with_handle, BindDecision, HandlerOutcome, ModuleHandler, RequestCtx, RouteBindRequest,
    RouteHandle,
};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, ExecutionMode, ManagementOperation,
        ManagementOperationKind, ModuleManifest, OperationDelivery, OperationPayload, ProviderRole,
        Tool,
    },
    peer::PEER_BUILD_CAPABILITY,
    scope::SCOPE_FEDERATED_CAPABILITY,
    session::{ModuleControlRequest, ModuleControlResponse},
    Flags, Frame, FrameType, ModuleHelloBody, Priority, PROTOCOL_VERSION,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::net::TcpStream;

const MODEFLIP_RESPONSE: &[u8] = b"mode-flip-ok";

struct Control {
    addr: SocketAddr,
    token: String,
}

impl Control {
    async fn request(&self, event: Event) -> Reply {
        // A held tool waits for the test to release it, up to the test call
        // deadline. Other messages should be handled as soon as they arrive.
        let budget = if matches!(event, Event::ModeFlipEntered) {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(30)
        };
        tokio::time::timeout(budget, async {
            let mut socket = TcpStream::connect(self.addr).await?;
            forwarded_provider_wire::write(
                &mut socket,
                &Request {
                    token: self.token.clone(),
                    event,
                },
            )
            .await?;
            forwarded_provider_wire::read(&mut socket).await
        })
        .await
        .expect("test rig did not answer the provider")
        .expect("provider control connection failed")
    }

    async fn notify(&self, event: Event) {
        assert!(matches!(self.request(event).await, Reply::Ack));
    }
}

enum Provider {
    Class(Mutex<HashMap<RouteHandle, String>>),
    Leaf,
    ModeFlip { response: Vec<u8> },
}

struct Handler {
    control: Control,
    provider: Provider,
}

#[async_trait::async_trait]
impl ModuleHandler for Handler {
    async fn on_bind(&self, req: &RouteBindRequest) -> BindDecision {
        if let Provider::Class(bindings) = &self.provider {
            bindings
                .lock()
                .unwrap()
                .insert(req.handle, req.identity.harness.clone());
        }
        BindDecision::accept()
    }

    async fn on_route_gone(&self, route: &RouteHandle) {
        if let Provider::Class(bindings) = &self.provider {
            bindings.lock().unwrap().remove(route);
        }
    }

    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        match &self.provider {
            Provider::Class(bindings) => {
                let stamp = bindings.lock().unwrap()[&ctx.route_handle()].clone();
                self.control.notify(Event::ClassStamp(stamp)).await;
                HandlerOutcome::Response(b"observed".to_vec())
            }
            Provider::Leaf => self.leaf(ctx, body).await,
            Provider::ModeFlip { response } => {
                self.control.notify(Event::ModeFlipEntered).await;
                self.control.notify(Event::ModeFlipCompleted).await;
                HandlerOutcome::Response(response.clone())
            }
        }
    }
}

impl Handler {
    async fn leaf(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        if let Some((head, payload)) = ctx.request_payload().unwrap() {
            assert_eq!(
                head,
                json!({"method":"echo_bytes", "params":{"kind":"binary"}})
            );
            ctx.mark_binary_reply();
            return HandlerOutcome::Response(payload.to_vec());
        }
        let request: Value = serde_json::from_slice(&body).unwrap();
        match request["method"].as_str() {
            Some("read") => HandlerOutcome::Response(br#"{"daemon":"target"}"#.to_vec()),
            Some("watch") => {
                self.control.notify(Event::LeafOpened).await;
                ctx.emit(br#"{"event":"daemon-watch"}"#.to_vec())
                    .await
                    .unwrap();
                ctx.cancelled().await;
                self.control.notify(Event::LeafCancelled).await;
                HandlerOutcome::Streamed
            }
            method => panic!("unexpected provider request: {method:?}"),
        }
    }
}

fn tool_manifest(module: &str, name: &str, mode: ExecutionMode) -> ModuleManifest {
    ModuleManifest::builder(module, "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ToolProvider {
            tools: vec![Tool {
                name: name.into(),
                description: (module == MODEFLIP)
                    .then(|| "catalog mutability reclassification probe".into()),
                execution_mode: mode,
                schema: json!({"type":"object"}),
            }],
            identity_scope: vec![],
            concurrency: Concurrency::Serial,
            emits_push: false,
            sub_supervises: false,
        }])
        .build()
}

fn leaf_manifest() -> ModuleManifest {
    let mut manifest = ModuleManifest::builder(LEAF, "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ManagementSurface {
            operations: ["read", "echo_bytes", "watch"]
                .into_iter()
                .map(|name| ManagementOperation {
                    name: name.into(),
                    description: None,
                    kind: ManagementOperationKind::Query,
                })
                .collect(),
            config_schema: json!({"type":"object"}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }])
        .build();
    manifest
        .operation_payload
        .insert("echo_bytes".into(), OperationPayload::new(128));
    manifest
        .operation_delivery
        .insert("watch".into(), OperationDelivery::Watch);
    manifest
}

// The SDK's on_bind receives decoded fields, not the daemon's JSON bytes.
// Read the supervised connection directly only for the byte recorder.
async fn record_routes(
    connection: &Path,
    control: Control,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut manifest = tool_manifest(ROUTE_RECORDER, "stamp", ExecutionMode::Pure);
    manifest.capabilities = Some(CapabilityDeclarations {
        provides: vec![
            SCOPE_FEDERATED_CAPABILITY.into(),
            PEER_BUILD_CAPABILITY.into(),
        ],
        requires: vec![],
        must_never_reach: vec![],
    });
    let mut stream = subc_client_rs::registration::adopt_channel()?
        .ok_or("route recorder must be started by the daemon")?;
    let conn = connection_file::read_for_client(connection)?;
    authenticate_client(&mut stream, &conn, Duration::from_secs(30)).await?;
    let control_flags = Flags::new(false, Priority::Interactive, false);
    let hello = ModuleHelloBody {
        manifest,
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: None,
        module_capabilities: None,
        resume_token: None,
    };
    let hello = Frame::build(
        FrameType::Hello,
        control_flags,
        0,
        0,
        1,
        serde_json::to_vec(&hello)?,
    )?;
    write_frame(&mut stream, &hello).await?;
    let ack = read_frame(&mut stream)
        .await?
        .ok_or("missing recorder HELLO_ACK")?;
    assert_eq!(
        ack.header.ty,
        FrameType::HelloAck,
        "recorder registration: {ack:?}"
    );
    assert_eq!(ack.header.corr, hello.header.corr);

    while let Some(frame) = read_frame(&mut stream).await? {
        let header = frame.header;
        let (flags, body) = match (header.ty, header.channel) {
            (FrameType::Request, 0) => {
                assert!(matches!(
                    serde_json::from_slice(&frame.body)?,
                    ModuleControlRequest::RouteBind { .. }
                ));
                (
                    control_flags,
                    serde_json::to_vec(&ModuleControlResponse::RouteBindAck {})?,
                )
            }
            (FrameType::Request, _) => (
                Flags::new(false, Priority::Interactive, false),
                b"observed".to_vec(),
            ),
            (FrameType::Goodbye, 0) => break,
            (FrameType::Goodbye, _) => continue,
            _ => return Err(format!("unexpected route recorder frame: {header:?}").into()),
        };
        let mut bytes = header.encode().to_vec();
        bytes.extend(frame.body);
        control.notify(Event::RecordedRequest(bytes)).await;
        let reply = Frame::build_with_version(
            header.ver,
            FrameType::Response,
            flags,
            header.channel,
            header.epoch,
            header.corr,
            body,
        )?;
        write_frame(&mut stream, &reply).await?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    let connection = args
        .windows(2)
        .find(|pair| pair[0] == "--subc")
        .map(|pair| Path::new(&pair[1]))
        .ok_or("missing --subc")?;
    let control = Control {
        addr: std::env::var(CONTROL_ENV)?.parse()?,
        token: std::env::var(TOKEN_ENV)?,
    };
    let (manifest, provider) = match std::env::var(MODULE_ENV)?.as_str() {
        CLASS => (
            tool_manifest(CLASS, "stamp", ExecutionMode::Pure),
            Provider::Class(Mutex::new(HashMap::new())),
        ),
        LEAF => (leaf_manifest(), Provider::Leaf),
        ROUTE_RECORDER => return record_routes(connection, control).await,
        MODEFLIP => {
            let Reply::ModeFlipConfig {
                mutating,
                response_bytes,
            } = control.request(Event::ModeFlipConfig).await
            else {
                return Err("test rig did not send modeflip configuration".into());
            };
            let mode = if mutating {
                ExecutionMode::Mutating
            } else {
                ExecutionMode::Pure
            };
            let response = MODEFLIP_RESPONSE
                .iter()
                .copied()
                .cycle()
                .take(response_bytes.unwrap_or(MODEFLIP_RESPONSE.len()))
                .collect();
            (
                tool_manifest(MODEFLIP, "write", mode),
                Provider::ModeFlip { response },
            )
        }
        _ => return Err("unknown forwarded test provider".into()),
    };
    let (_handle, serve) =
        serve_with_handle(connection, manifest, Handler { control, provider }).await?;
    serve.await?;
    Ok(())
}
