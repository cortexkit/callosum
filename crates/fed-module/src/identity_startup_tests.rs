use super::*;

#[tokio::test]
async fn health_summary_explains_wait_for_vault_identity() {
    let handler = tests::test_handler();
    handler.state.health.set_identity_unavailable();

    let report = handler.health().await;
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
async fn health_summary_is_absent_when_ok() {
    let handler = tests::test_handler();
    handler.state.health.set_for_peer(
        DeviceKeypair::generate().unwrap().public(),
        "Unpaired device",
        "unpaired",
    );

    let report = handler.health().await;
    assert_eq!(report.status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(report.summary, None);
    assert_eq!(report.detail, None);
}

#[tokio::test]
async fn unsupported_vault_reports_a_failing_start_with_one_summary_line() {
    let handler = tests::test_handler();
    handler.state.health.set_vault_upgrade_required();
    let report = handler.health().await;
    assert_eq!(report.status, subc_protocol::session::HealthStatus::Failing);
    assert_eq!(
        report.summary.as_deref(),
        Some("Update the Credential Vault: Connected Devices needs a newer version to start")
    );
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
    let report = handler.health().await;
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
    let consumer = body.find("ConsumerDispatchShared::connect(").unwrap();
    let identity = body.find("secret_source::wait_for_identity(").unwrap();
    let runtime = body.find("Arc::new(Shared {").unwrap();
    assert!(registered < consumer && consumer < identity && identity < runtime);
}
