use super::*;
use fed_module::settings::{ActiveSettings, Delivery, DeveloperFlags};
use serde_json::json;
use subc_client_rs::config::{
    ConfigAvailability, ConfigError, ConfigState, ConfigStatus, ConfigView,
};
use subc_protocol::session::{HealthReport, HealthStatus, HEALTH_SUMMARY_MAX_CHARS};

fn settings_handler(user_file: PathBuf) -> (FedModuleHandler, Arc<ModuleSettings>) {
    let mut handler = tests::test_handler();
    let flags = DeveloperFlags::default();
    let settings = Arc::new(ModuleSettings {
        module_id: "callosum".into(),
        user_file,
        flags,
        active: ActiveSettings::new(flags),
    });
    Arc::get_mut(&mut handler.state).unwrap().settings = Some(Arc::clone(&settings));
    (handler, settings)
}

async fn checked_health(handler: &FedModuleHandler) -> HealthReport {
    let (report, _) = handler.health_report_and_causes().await;
    // The supervisor drops invalid summaries in subc-daemon/src/health_summary.rs.
    if let Some(summary) = &report.summary {
        assert!(!summary.trim().is_empty());
        assert!(
            summary.chars().count() <= HEALTH_SUMMARY_MAX_CHARS,
            "{summary}"
        );
        assert!(
            !summary.chars().any(
                |ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}' | '{' | '[' | '`')
            ),
            "daemon would drop {summary:?}"
        );
    }
    report
}

#[tokio::test]
async fn health_summary_explains_wait_for_vault_identity() {
    let handler = tests::test_handler();
    handler.state.health.set_identity_unavailable();

    let report = checked_health(&handler).await;
    assert_eq!(
        report.status,
        subc_protocol::session::HealthStatus::Degraded
    );
    assert_eq!(
        report.summary.as_deref(),
        Some("Waiting for the vault to load this computer's identity"),
    );
    assert_eq!(report.detail, None);
    assert_eq!(
        report.metrics.unwrap()["identity_error"],
        "identity_unavailable"
    );
}

#[tokio::test]
async fn failed_identity_attempt_keeps_startup_health_degraded() {
    let handler = tests::test_handler();
    handler.state.set_startup_stage(Some((
        "identity",
        "Waiting for the vault to load this computer's identity",
    )));
    handler.state.health.set_identity_waiting();
    assert_eq!(checked_health(&handler).await.status, HealthStatus::Ok);
    handler.state.health.set_identity_unavailable();

    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Degraded);
    assert_eq!(
        report.metrics.unwrap()["identity_error"],
        "identity_unavailable"
    );
    let summary = report.summary.unwrap();
    assert!(summary.chars().count() < 200);
    assert!(!summary.contains(['\n', '\r', '{', '[']));

    handler.state.health.set_vault_upgrade_required();
    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Failing);
    assert_eq!(
        report.metrics.unwrap()["identity_error"],
        "vault_upgrade_required"
    );
}

#[tokio::test]
async fn health_summary_is_absent_when_ok() {
    let handler = tests::test_handler();
    handler.state.health.set_for_peer(
        DeviceKeypair::generate().unwrap().public(),
        "Unpaired device",
        "unpaired",
    );

    let report = checked_health(&handler).await;
    assert_eq!(report.status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(report.summary, None);
    assert_eq!(report.detail, None);
}

#[test]
fn provider_readiness_is_published_after_catalog_and_listener_setup() {
    let manifest = serde_json::to_value(local_manifest(MODULE_ID)).unwrap();
    assert_eq!(manifest["ready"], false, "provider must register unready");

    let source = crate::source_scan::code(include_str!("main.rs"));
    let startup = source
        .split_once("async fn run_module(")
        .unwrap()
        .1
        .split_once("let mut sigterm =")
        .unwrap()
        .0;
    let after_catalog = startup
        .split_once("seed_catalog_hub(&shared).await?")
        .expect("catalog seed completes before advertising readiness")
        .1;
    let listener_branch = after_catalog
        .split_once("let listener_task = if let Some(listener) = listener {")
        .unwrap()
        .1;
    let after_dial_out = listener_branch
        .split_once("} else {\n        None\n    };")
        .expect("the listener path is optional for dial-out-only startup")
        .1;
    let after_both_listener_paths = after_dial_out
        .split_once("spawn_local_candidate_advertiser(Arc::clone(&shared), local_network, wakes.clone()).await")
        .expect("candidate setup runs after either binding or selecting dial-out only")
        .1;
    // A damaged store ends the start: ready then means that every call is refused.
    let (before_store, damaged) = startup[..startup.len() - after_both_listener_paths.len()]
        .split_once("Err(BootStoreError::Damaged(error)) => {")
        .unwrap();
    let (damaged, after_store) = damaged
        .split_once("Err(BootStoreError::Other(error))")
        .unwrap();
    assert!(damaged.contains(".wait_with_damaged_store(&error, connection_end)"));
    assert!(!before_store.contains(".set_ready(true)"));
    assert!(!after_store.contains(".set_ready(true)"));
    assert!(after_both_listener_paths.contains(".set_ready(true)"));
}

#[tokio::test]
async fn startup_health_can_explain_waiting_for_catalog_without_marking_it_unhealthy() {
    let handler = tests::test_handler();
    handler
        .state
        .set_startup_stage(Some(("catalog", "Waiting for the local module catalog")));
    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Ok);
    assert_eq!(report.metrics.unwrap()["startup_stage"], "catalog");
    assert_eq!(
        report.summary.as_deref(),
        Some("Waiting for the local module catalog")
    );

    handler.state.set_startup_stage(None);
    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Ok);
    assert!(report.metrics.unwrap().get("startup_stage").is_none());
    assert_eq!(report.summary, None);
}

#[tokio::test]
async fn unsupported_vault_reports_a_failing_start_with_one_summary_line() {
    let handler = tests::test_handler();
    handler.state.health.set_vault_upgrade_required();
    let report = checked_health(&handler).await;
    assert_eq!(report.status, subc_protocol::session::HealthStatus::Failing);
    assert_eq!(
        report.summary.as_deref(),
        Some("Update the Credential Vault: Connected Devices needs a newer version to start")
    );
}

/// The two sentences stand alone, also beside the startup stage and other news.
#[tokio::test]
async fn an_identity_that_is_not_this_computers_reports_a_failing_start() {
    let handler = tests::test_handler();
    handler.state.set_startup_stage(Some((
        "identity",
        "Waiting for the vault to load this computer's identity",
    )));
    for (missing, code, start) in [
        (
            true,
            "identity_missing",
            "This computer's identity isn't in",
        ),
        (
            false,
            "identity_of_another_computer",
            "The Credential Vault holds another computer's identity",
        ),
    ] {
        if missing {
            handler.state.health.set_identity_missing();
        } else {
            handler.state.health.set_identity_of_another_computer();
        }
        let report = checked_health(&handler).await;
        assert_eq!(report.status, HealthStatus::Failing);
        assert!(report.summary.unwrap().starts_with(start));
        assert_eq!(report.metrics.unwrap()["identity_error"], code);
    }
}

fn active_view(effective: Value) -> ConfigView {
    ConfigView::new(
        1,
        effective,
        Default::default(),
        vec![],
        ConfigStatus::Active,
    )
}

/// The service sends new settings by itself once it accepts them, and nobody may
/// be there to restart Connected Devices.
#[tokio::test]
async fn refused_settings_keep_the_start_waiting_until_good_ones_come() {
    let root = tests::temp_dir("settings-refusal");
    let (handler, settings) = settings_handler(root.join("callosum.jsonc"));
    handler.state.health.set_identity_unavailable();
    handler
        .on_config_error(ConfigError::Refused(subc_protocol::ErrorBody::new(
            "value_invalid",
            "schema number is not lossless",
        )))
        .await;

    let (_connected, mut ended) = tokio::sync::oneshot::channel();
    let startup = settings.ready_at_start(&mut ended);
    tokio::pin!(startup);
    assert!(
        futures_util::poll!(&mut startup).is_pending(),
        "refused settings must not open storage"
    );
    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Failing);
    assert_eq!(report.summary.as_deref(), Some("Connected Devices settings were refused by the CortexKit service: value_invalid: schema number is not lossless"));
    assert_eq!(report.metrics.unwrap()["settings_delivery"], "failed");

    // Another refusal changes only the reason that health gives.
    handler
        .on_config_state(ConfigState::AnchorPending {
            view: ConfigAvailability::NoApprovedConfig,
            refusal: subc_protocol::ErrorBody::new("anchor_pending", "not saved yet"),
        })
        .await;
    assert!(futures_util::poll!(&mut startup).is_pending());
    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Failing);
    assert_eq!(
        report.summary.as_deref(),
        Some("Connected Devices settings were refused by the CortexKit service: anchor_pending: not saved yet")
    );
    assert!(!settings.user_file.exists());
    assert!(handler.state.store.lock().unwrap().is_none());

    let view = active_view(json!({"network":{"router_port_mapping":false}}));
    handler.config_apply(view.clone()).await.unwrap();
    handler.on_config_state(ConfigState::Active(view)).await;
    assert_eq!(startup.await.unwrap(), Ok(Delivery::Active));
    assert!(!settings.active.startup_snapshot().live.wan_port_mapping);
    let report = checked_health(&handler).await;
    assert_eq!(
        report.summary.as_deref(),
        Some("Waiting for the vault to load this computer's identity")
    );
    let metrics = report.metrics.unwrap();
    assert_eq!(metrics["settings_first_delivery"], "failed");
    assert_eq!(metrics["settings_delivery"], "active");
    assert!(metrics.get("settings_error").is_none(), "{metrics}");
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn a_connection_that_ends_while_settings_are_refused_ends_the_start() {
    let (handler, settings) = settings_handler(PathBuf::from("unused/callosum.jsonc"));
    handler
        .on_config_error(ConfigError::Refused(subc_protocol::ErrorBody::new(
            "value_invalid",
            "refused",
        )))
        .await;
    let (connected, mut ended) = tokio::sync::oneshot::channel();
    let startup = settings.ready_at_start(&mut ended);
    tokio::pin!(startup);
    assert!(futures_util::poll!(&mut startup).is_pending());
    drop(connected);
    assert_eq!(startup.await.unwrap(), Err(ConnectionEnd::Closed));
}

/// The service doesn't send anything after a mere timeout, so waiting would keep
/// Connected Devices off until somebody restarts it. An error ends the program
/// with a failure, and the service starts it again.
#[tokio::test]
async fn no_usable_answer_about_the_settings_ends_the_start_with_an_error() {
    for refused_before in [false, true] {
        for (error, code) in [
            (ConfigError::Timeout, "config_timeout"),
            (
                ConfigError::Protocol("unexpected reply".into()),
                "config_protocol_error",
            ),
            (ConfigError::ConnectionClosed, "connection_closed"),
        ] {
            let (handler, settings) = settings_handler(PathBuf::from("unused/callosum.jsonc"));
            let (_connected, mut ended) = tokio::sync::oneshot::channel();
            let startup = settings.ready_at_start(&mut ended);
            tokio::pin!(startup);
            if refused_before {
                handler
                    .on_config_error(ConfigError::Refused(subc_protocol::ErrorBody::new(
                        "value_invalid",
                        "refused",
                    )))
                    .await;
            }
            assert!(futures_util::poll!(&mut startup).is_pending(), "{code}");

            handler.on_config_error(error).await;
            let ended = startup.await.unwrap_err();
            assert!(ended.contains(code), "{ended}");
            let report = checked_health(&handler).await;
            assert_eq!(report.status, HealthStatus::Failing);
            assert_eq!(
                report.summary.as_deref(),
                Some("Connected Devices got no usable answer about its settings from the CortexKit service, so it starts again")
            );
            assert_eq!(report.metrics.unwrap()["settings_error"]["code"], code);
        }
    }
}

/// A planned stop drops the open request first and is reported right after. It must
/// not count as a failed start.
#[tokio::test(start_paused = true)]
async fn a_planned_stop_that_drops_the_settings_request_is_no_failure() {
    let (handler, settings) = settings_handler(PathBuf::from("unused/callosum.jsonc"));
    let (connected, mut ended) = tokio::sync::oneshot::channel();
    let startup = settings.ready_at_start(&mut ended);
    tokio::pin!(startup);
    handler.on_config_error(ConfigError::ConnectionClosed).await;
    assert!(futures_util::poll!(&mut startup).is_pending());
    connected.send(ConnectionEnd::Goodbye).unwrap();
    assert_eq!(startup.await.unwrap(), Err(ConnectionEnd::Goodbye));
}

/// The library confirms settings to the service after it has handed them over. A
/// lost confirmation, which can arrive before the start has looked, takes
/// nothing away from the settings.
#[tokio::test]
async fn no_answer_after_good_settings_does_not_stop_the_start() {
    let (handler, settings) = settings_handler(PathBuf::from("unused/callosum.jsonc"));
    let view = active_view(json!({}));
    handler.config_apply(view.clone()).await.unwrap();
    handler.on_config_state(ConfigState::Pending(view)).await;
    handler.on_config_error(ConfigError::Timeout).await;

    let (_connected, mut ended) = tokio::sync::oneshot::channel();
    assert_eq!(
        settings.ready_at_start(&mut ended).await.unwrap(),
        Ok(Delivery::Pending)
    );
    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Degraded);
    assert!(
        report.summary.as_deref().is_some_and(|summary| summary
            .starts_with("Connected Devices got no usable answer about its settings from the CortexKit service, so it keeps the ones it has")),
        "{:?}",
        report.summary
    );
}

#[tokio::test]
async fn a_planned_stop_that_cuts_off_the_answer_is_not_a_failure() {
    let (handler, settings) = settings_handler(PathBuf::from("unused/callosum.jsonc"));
    handler.on_config_error(ConfigError::ConnectionClosed).await;
    let (connected, mut ended) = tokio::sync::oneshot::channel();
    connected.send(ConnectionEnd::Goodbye).unwrap();
    assert_eq!(
        settings.ready_at_start(&mut ended).await.unwrap(),
        Err(ConnectionEnd::Goodbye)
    );
}

#[tokio::test]
async fn gated_first_delivery_boots_defaults_and_says_so_in_health() {
    let (handler, settings) = settings_handler(PathBuf::from("unused/callosum.jsonc"));
    handler
        .on_config_state(ConfigState::ConfigGated {
            view: ConfigAvailability::NoApprovedConfig,
            refusal: subc_protocol::ErrorBody::new("config_gated", "no approval"),
        })
        .await;
    let (_connected, mut ended) = tokio::sync::oneshot::channel();
    assert_eq!(
        settings.ready_at_start(&mut ended).await.unwrap(),
        Ok(Delivery::Gated)
    );
    assert_eq!(
        settings.active.startup_snapshot(),
        fed_module::settings::Settings::default()
    );

    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Degraded);
    assert_eq!(
        report.summary.as_deref(),
        Some("Using default settings until your settings are approved")
    );
    let metrics = report.metrics.unwrap();
    assert_eq!(metrics["settings_first_delivery"], "gated");
}

#[tokio::test]
async fn later_refusal_keeps_the_view_and_shortens_an_oversized_message() {
    let (handler, settings) = settings_handler(PathBuf::from("unused/callosum.jsonc"));
    let view = active_view(json!({"network":{"router_port_mapping":false}}));
    handler.config_apply(view.clone()).await.unwrap();
    handler.on_config_state(ConfigState::Active(view)).await;
    let message = format!("bad [value\n{{}} `operator`\u{2028} {}", "é".repeat(200));
    handler
        .on_config_error(ConfigError::Refused(subc_protocol::ErrorBody::new(
            "value_invalid",
            &message,
        )))
        .await;

    let (_connected, mut ended) = tokio::sync::oneshot::channel();
    assert_eq!(
        settings.ready_at_start(&mut ended).await.unwrap(),
        Ok(Delivery::Active)
    );
    assert!(!settings.active.startup_snapshot().live.wan_port_mapping);
    let report = checked_health(&handler).await;
    assert_eq!(report.status, HealthStatus::Degraded);
    let summary = report.summary.unwrap();
    assert!(
        summary.starts_with(
            "Connected Devices settings were refused by the CortexKit service: value_invalid:"
        ),
        "{summary}"
    );
    assert!(summary.ends_with('…'), "{summary}");
    let metrics = report.metrics.unwrap();
    assert_eq!(metrics["settings_error"]["message"], message);
}

#[tokio::test]
async fn identity_unavailable_serves_health_but_refuses_management_until_ready() {
    let root = tests::temp_dir("identity-startup-gate");
    let handler = tests::test_handler();
    let state = handler.state.clone();
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    *state.store.lock().unwrap() = Some(Arc::new(FedStore::open(&descriptor).unwrap()));
    state.health.set_identity_unavailable();
    let report = checked_health(&handler).await;
    assert_eq!(
        report.status,
        subc_protocol::session::HealthStatus::Degraded
    );
    assert_eq!(
        report.metrics.unwrap()["identity_error"],
        "identity_unavailable"
    );
    let mut module =
        subc_client_rs::test_support::ModuleHarness::start(move |_| handler, Vec::new()).await;
    let route = module
        .bind_route(
            subc_client_rs::RouteBindRequest::new(
                subc_client_rs::RouteHandle::detached(7, 1),
                subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "callosum".into(),
                },
                subc_protocol::BindIdentity::new("test", "identity-startup"),
            )
            .with_principal(subc_protocol::Principal::Direct),
        )
        .await;
    for (ready, expected) in [(false, "fed_not_ready"), (true, "not_enrolled")] {
        if ready {
            state.health.clear_identity_error();
        }
        let body = serde_json::to_vec(
            &serde_json::json!({"method": ACCOUNT_READ_OPERATION, "params": {}}),
        )
        .unwrap();
        let corr = module.send_request(route, body).await;
        let reply = module.read_reply(route, corr).await;
        let value: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(value["code"], expected);
    }
    // When the connection ends, the handler waits until the program's main has
    // finished the teardown. No main runs in this test.
    state.registration_teardown.finished.cancel();
    module.shutdown().await;
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn identity_vault_bootstrap_follows_registration_and_precedes_runtime() {
    let source = include_str!("main.rs");
    let body = source
        .split("async fn run_module(")
        .nth(1)
        .unwrap()
        .split("struct RegistrationTeardown")
        .next()
        .unwrap();
    let registered = body.find("serve_with_handle(").unwrap();
    let settings = body.find(".ready_at_start(").unwrap();
    let lease = body.find("cortexkit_store::acquire_store_lease(").unwrap();
    let marker = body.find("start_anew::Marker::read(").unwrap();
    let recovery = body.find("start_anew::finish_marked(").unwrap();
    let store = body.find("open_boot_store_off_worker(").unwrap();
    let consumer = store
        + body[store..]
            .find("ConsumerDispatchShared::connect(")
            .unwrap();
    let identity = body
        .find("secret_source::wait_for_identity_observed(")
        .unwrap();
    let runtime = body.find("Arc::new(Shared {").unwrap();
    assert!(registered < settings && settings < lease && lease < marker);
    assert!(marker < recovery && recovery < store && store < consumer);
    assert!(consumer < identity && identity < runtime);
    // Without the `?`, a start that got no answer would go on or end as a wanted
    // stop, and the service wouldn't start the program again.
    assert!(body.contains(".ready_at_start(&mut connection_end).await?"));
}

/// The lists of paired devices and the key book for guards answer `fed_not_ready`
/// until every pairing is loaded. Published before that, they would name no device
/// as paired for a moment, and a reader would take that for the news that nobody is
/// paired any more.
#[test]
fn local_device_lists_open_only_after_the_roster_is_loaded() {
    let source = crate::source_scan::code(include_str!("main.rs"));
    let startup = source
        .split_once("async fn run_module(")
        .unwrap()
        .1
        .split_once("let mut sigterm =")
        .unwrap()
        .0;
    let loaded = startup.find("} = replay_roster_then_bind(").unwrap();
    // The key book for guards names the paired computers, too.
    for opens in [
        "= Some(Arc::clone(&rendezvous_runtime));",
        ".fleet_carrier.set(",
    ] {
        let opened: Vec<_> = startup.match_indices(opens).map(|(at, _)| at).collect();
        assert_eq!(opened.len(), 1, "{opens} is in one place");
        assert!(loaded < opened[0], "{opens} comes before the pairings");
    }
}
