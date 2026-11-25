//! Run the shared provider kit through callosum's real daemon tool route.

use crate::common::*;
use async_trait::async_trait;
use cortexkit_role_harness::{
    Harness, HarnessError, KillPoint, KillReport, PointDeclaration, RouteStamp, Trigger,
};
use cortexkit_role_tool_provider_conformance::{
    run_suite, CallSpec, Capability, Exchange, ObservedFrame, RouteFailure, ScopedPrincipals,
    SuiteVerdict, ToolProviderSubject, ToolRoute,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path, time::Duration};
use subc_protocol::{frame::Frame, BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, sync::Mutex};

const TIMEOUT: Duration = Duration::from_secs(30);
struct Provider;
struct Route {
    connection: Mutex<Connection>,
}
struct Connection {
    stream: TcpStream,
    channel: u16,
    epoch: u32,
    correlation: u64,
}

#[async_trait]
impl ToolRoute for Route {
    async fn request(&self, body: Value) -> Result<Exchange, RouteFailure> {
        let mut connection = self.connection.lock().await;
        connection.correlation += 1;
        let corr = connection.correlation;
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            connection.channel,
            connection.epoch,
            corr,
            serde_json::to_vec(&body).map_err(|e| RouteFailure::new(e.to_string()))?,
        )
        .map_err(|e| RouteFailure::new(e.to_string()))?;
        write_frame(&mut connection.stream, &frame)
            .await
            .map_err(|e| RouteFailure::new(e.to_string()))?;
        let deadline = tokio::time::Instant::now() + TIMEOUT;
        let mut terminal = false;
        let mut quiet_until = None;
        let mut exchange = Exchange::default();
        loop {
            // Keep observing briefly after a terminal so duplicate terminal frames fail the kit.
            let until = quiet_until.unwrap_or(deadline);
            let frame =
                match tokio::time::timeout_at(until, read_frame(&mut connection.stream)).await {
                    Err(_) if terminal => return Ok(exchange),
                    Err(_) => return Err(RouteFailure::new("provider request timed out")),
                    Ok(result) => result
                        .map_err(|e| RouteFailure::new(e.to_string()))?
                        .ok_or_else(|| RouteFailure::new("provider connection closed"))?,
                };
            if frame.header.corr != corr || frame.header.channel != connection.channel {
                continue;
            }
            let observed = match frame.header.ty {
                FrameType::Response => ObservedFrame::Response(
                    serde_json::from_slice(&frame.body)
                        .map_err(|e| RouteFailure::new(e.to_string()))?,
                ),
                FrameType::Error => ObservedFrame::Error(
                    serde_json::from_slice(&frame.body)
                        .map_err(|e| RouteFailure::new(e.to_string()))?,
                ),
                FrameType::StreamData => ObservedFrame::Data(
                    serde_json::from_slice(&frame.body)
                        .map_err(|e| RouteFailure::new(e.to_string()))?,
                ),
                FrameType::StreamEnd => ObservedFrame::StreamEnd,
                _ => return Err(RouteFailure::new("unexpected frame on the tool route")),
            };
            terminal |= observed.is_terminal();
            if terminal && quiet_until.is_none() {
                quiet_until = Some(tokio::time::Instant::now() + Duration::from_millis(50));
            }
            exchange.frames.push(observed);
        }
    }

    async fn request_then_cancel(&self, _body: Value) -> Result<Exchange, RouteFailure> {
        Err(RouteFailure::new("no cancellable-call fixture is declared"))
    }
}

#[async_trait]
impl Harness for Provider {
    type Handle = DaemonRig;
    type Route = Route;

    fn declared_points(&self) -> Vec<PointDeclaration> {
        vec![]
    }

    async fn spawn(&self, state_root: &Path) -> Result<DaemonRig, HarnessError> {
        std::fs::create_dir_all(state_root).map_err(|e| HarnessError::new(e.to_string()))?;
        let key = state_root.join("device.key");
        fed_init(&key);
        let profile = state_root.join("profile.json");
        std::fs::write(
            &profile,
            serde_json::to_vec(&rig_profile(json!({
                "device_key_path":key,"listen_addr":"127.0.0.1:0","peers":[]
            })))
            .unwrap(),
        )
        .map_err(|e| HarnessError::new(e.to_string()))?;
        Ok(start_daemon_in(
            &ckdev_subc(),
            state_root.to_owned(),
            None,
            callosum_daemon_config(&profile),
            TIMEOUT,
        )
        .await)
    }

    async fn route(&self, handle: &DaemonRig, stamp: &RouteStamp) -> Result<Route, HarnessError> {
        if stamp.principal != "direct" || stamp.scope.is_some() {
            return Err(HarnessError::new(
                "only the direct unscoped fixture is declared",
            ));
        }
        let mut stream = connect_consumer(&handle.connection_file).await;
        let opened = control_rpc(
            &mut stream,
            1,
            json!({
                "op":"route.open", "target":RouteTarget::ToolProvider{module_id:"callosum".into()},
                "identity":BindIdentity::new("provider-conformance", "fixture"),
                "role_versions":{"tool-provider":"v1"}
            }),
            TIMEOUT,
        )
        .await;
        if opened.header.ty != FrameType::Response {
            return Err(HarnessError::new(String::from_utf8_lossy(&opened.body)));
        }
        let body: Value =
            serde_json::from_slice(&opened.body).map_err(|e| HarnessError::new(e.to_string()))?;
        Ok(Route {
            connection: Mutex::new(Connection {
                stream,
                channel: body["route_channel"].as_u64().unwrap() as u16,
                epoch: body["route_epoch"].as_u64().unwrap() as u32,
                correlation: 1,
            }),
        })
    }

    async fn kill_at(
        &self,
        _handle: DaemonRig,
        _point: &KillPoint,
        _trigger: Trigger<'_>,
    ) -> Result<KillReport, HarnessError> {
        Err(HarnessError::new("no crash points are declared"))
    }

    async fn restart(&self, _state_root: &Path) -> Result<DaemonRig, HarnessError> {
        Err(HarnessError::new("no crash-restart fixture is declared"))
    }
}

#[async_trait]
impl ToolProviderSubject for Provider {
    fn capabilities(&self) -> BTreeSet<Capability> {
        // The queue receipt ends the local call immediately. Later notices use
        // agent.inbox, not tool.withdraw, late_results or reply custody, so the
        // held-call, approval-execution and custody fixtures do not apply.
        // Every ScopeStamp case also requires HeldCalls or LateResults: the kit
        // checks scopes on those protocols, not deferred request namespaces.
        // Supplying scoped principals alone would exercise no additional case.
        // Namespace isolation is covered by the deferred-tools access tests.
        //
        // There is no per-tool disable switch or slow local call to cancel;
        // federation_call_cancel acts on work whose queue receipt already ended.
        // No user commands, system text, presets, model selectors or nondefault
        // call modes are served. Replies are plain JSON, without tool-result/v1,
        // legacy result-format negotiation or held-reply/v1 declarations.
        BTreeSet::from([Capability::CallKey, Capability::SchemaPin])
    }
    fn plain_stamp(&self) -> RouteStamp {
        RouteStamp {
            principal: "direct".into(),
            scope: None,
        }
    }
    fn scoped_principals(&self) -> Option<ScopedPrincipals> {
        None
    }
    fn catalog_arguments(&self) -> Value {
        json!({"params":{}})
    }
    fn quick_call(&self) -> CallSpec {
        (
            fed_module::CALL_STATUS_TOOL.into(),
            json!({"request_id":"fixture-unknown"}),
        )
    }
    fn slow_call(&self) -> Option<CallSpec> {
        None
    }
    fn disabled_tool(&self) -> Option<String> {
        None
    }
    fn held_call(&self, _marker: &Path) -> Option<CallSpec> {
        None
    }
    async fn await_held(&self, _call_key: &str) -> Result<(), HarnessError> {
        Err(HarnessError::new("no held-call fixture is declared"))
    }
    async fn approve(&self, _call_key: &str) -> Result<(), HarnessError> {
        Err(HarnessError::new("no approval fixture is declared"))
    }
    async fn settle(&self) {}
}

#[tokio::test]
#[ignore = "builds the sibling daemon and binds loopback ports"]
async fn deferred_tools_pass_shared_provider_conformance() {
    let root = TempDir::new("tool-provider-conformance");
    let report = run_suite(&Provider, &root.path.join("suite"))
        .await
        .unwrap();
    println!("{}", report.render());
    assert_eq!(
        report.verdict,
        SuiteVerdict::ConformingForDeclaredCapabilities {
            skipped: vec![
                Capability::UserCommands,
                Capability::ScopeStamp,
                Capability::ToolVersions,
                Capability::HeldCalls,
                Capability::DisableTool,
                Capability::Cancellation,
                Capability::ApprovalExecution,
                Capability::LateResults,
                Capability::ReplyCustody,
                Capability::ReplyCustodyPure,
                Capability::ReplyCustodyHeld,
                Capability::ReplyCustodyRefusal,
                Capability::ReplyCustodyCatalogChange,
                Capability::SystemText,
                Capability::SystemTextFacts,
                Capability::CallModes,
                Capability::ToolResultV1,
                Capability::LegacyReply,
                Capability::HeldReplyV1,
                Capability::CatalogCapabilityFilter,
                Capability::CatalogModel,
                Capability::Presets,
                Capability::SystemTextOptionalPreset,
            ],
        }
    );
}
