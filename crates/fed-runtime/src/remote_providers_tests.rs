use super::*;

fn computer(fingerprint: &str, box_id: Option<&str>, name: &str, modules: &[&str]) -> Computer {
    Computer {
        fingerprint: fingerprint.into(),
        box_id: box_id.map(str::to_owned),
        name: name.into(),
        reachable: false,
        away_since_ms: None,
        modules: modules.iter().map(|module| (*module).into()).collect(),
        modules_known: None,
    }
}

fn caller(module: &str) -> Principal {
    Principal::Reserved {
        module_id: module.into(),
    }
}

fn request(operation: &str) -> Value {
    json!({"method": operation, "params": {}})
}

fn refusal(outcome: HandlerOutcome) -> Value {
    let HandlerOutcome::Error { code, message } = outcome else {
        panic!("expected refusal, got {outcome:?}")
    };
    json!({"code": code, "message": message})
}

async fn next_snapshot(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) -> Value {
    let body = tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("watch snapshot timed out")
        .expect("watch ended");
    serde_json::from_slice(&body).unwrap()
}

#[test]
fn remote_providers_snapshot_content_ordering_and_revision() {
    let mut revision = Revision::default();
    let snapshot = revision.snapshot(vec![
        computer(
            &"22".repeat(16),
            None,
            "Fixture laptop",
            &["occipital", "aft", "aft"],
        ),
        computer(
            &"11".repeat(16),
            Some(&"aa".repeat(16)),
            "Fixture desktop",
            &["occipital"],
        ),
    ]);
    assert_eq!(
        snapshot,
        json!({"version":"1", "computers":[
            {"fingerprint":"11".repeat(16),"box_id":"aa".repeat(16),"name":"Fixture desktop","reachable":false,"modules":["occipital"]},
            {"fingerprint":"22".repeat(16),"name":"Fixture laptop","reachable":false,"modules":["aft","occipital"]}
        ]})
    );
    assert_eq!(
        revision.snapshot(vec![]),
        json!({"version":"2", "computers":[]})
    );
    assert_eq!(revision.snapshot(vec![])["version"], "2");
}

#[test]
fn remote_providers_revision_tracks_changes_to_the_away_timestamp() {
    let mut revision = Revision::default();
    let mut snapshot = |since: &str| {
        let mut row = computer(&"11".repeat(16), None, "Fixture desktop", &["aft"]);
        row.away_since_ms = Some(since.into());
        revision.snapshot(vec![row])
    };
    assert_eq!(snapshot("100")["version"], "1");
    assert_eq!(snapshot("100")["version"], "1");
    assert_eq!(snapshot("200")["version"], "2");
}

#[tokio::test]
async fn remote_providers_refuses_unauthorized_callers_before_params_or_runtime() {
    for operation in [
        REMOTE_PROVIDERS_READ_OPERATION,
        REMOTE_PROVIDERS_WATCH_OPERATION,
    ] {
        assert!(crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&operation));
    }
    // The read serves prefrontal and the on-demand Tracker (astrocyte); the
    // watch serves prefrontal only. Every other caller is refused before params
    // are parsed or runtime state is read.
    for principal in [
        None,
        Some(Principal::Direct),
        Some(caller("prefrontal-core")),
        Some(caller("claustrum")),
        Some(caller("ckbus")),
        Some(caller("occipital")),
    ] {
        let malformed =
            json!({"method": REMOTE_PROVIDERS_READ_OPERATION, "params": {"unexpected":true}});
        assert_eq!(
            refusal(handle_value(None, principal.as_ref(), &malformed).await),
            json!({"code":"fed_not_authorized", "message":"remote providers require reserved:prefrontal or reserved:astrocyte"})
        );
        let well_formed = request(REMOTE_PROVIDERS_READ_OPERATION);
        assert_eq!(
            refusal(handle_value(None, principal.as_ref(), &well_formed).await)["code"],
            "fed_not_authorized"
        );
    }
    for principal in [
        None,
        Some(Principal::Direct),
        Some(caller("prefrontal-core")),
        Some(caller("claustrum")),
        Some(caller("ckbus")),
        Some(caller("occipital")),
        Some(caller("astrocyte")),
    ] {
        let malformed =
            json!({"method": REMOTE_PROVIDERS_WATCH_OPERATION, "params": {"unexpected":true}});
        let outcome = serve_watch(
            None,
            principal.as_ref(),
            &malformed,
            |_| async { panic!("refused caller emitted") },
            std::future::pending(),
            Duration::ZERO,
            crate::devices_watch::SIGNALLED_BACKSTOP,
        )
        .await;
        assert_eq!(
            refusal(outcome),
            json!({"code":"fed_not_authorized", "message":"remote providers require reserved:prefrontal"})
        );
        let well_formed = request(REMOTE_PROVIDERS_WATCH_OPERATION);
        let outcome = serve_watch(
            None,
            principal.as_ref(),
            &well_formed,
            |_| async { panic!("refused caller emitted") },
            std::future::pending(),
            Duration::ZERO,
            crate::devices_watch::SIGNALLED_BACKSTOP,
        )
        .await;
        assert_eq!(refusal(outcome)["code"], "fed_not_authorized");
    }
    let prefrontal = caller("prefrontal");
    assert_eq!(
        refusal(
            handle_value(
                None,
                Some(&prefrontal),
                &request(REMOTE_PROVIDERS_READ_OPERATION)
            )
            .await
        )["code"],
        "fed_not_ready"
    );
    assert_eq!(
        refusal(
            handle_value(
                None,
                Some(&prefrontal),
                &json!({"method":REMOTE_PROVIDERS_READ_OPERATION,"params":{"extra":1}})
            )
            .await
        )["code"],
        "fed_bad_request"
    );
}

#[tokio::test]
async fn remote_providers_read_admits_astrocyte_for_on_demand_inventory() {
    let astrocyte = caller("astrocyte");
    let read = request(REMOTE_PROVIDERS_READ_OPERATION);
    assert!(check_request(Some(&astrocyte), &read, REMOTE_PROVIDERS_READ_OPERATION).is_ok());
    // Authorization passes, so a well-formed read reaches the runtime lookup
    // (which reports not-ready here) instead of being refused as unauthorized.
    assert_eq!(
        refusal(handle_value(None, Some(&astrocyte), &read).await)["code"],
        "fed_not_ready"
    );
    assert_eq!(
        refusal(
            handle_value(
                None,
                Some(&astrocyte),
                &json!({"method":REMOTE_PROVIDERS_READ_OPERATION,"params":{"extra":1}})
            )
            .await
        )["code"],
        "fed_bad_request"
    );
    // The Tracker reads on demand with a short cache; it does not watch.
    let watch = request(REMOTE_PROVIDERS_WATCH_OPERATION);
    assert!(check_request(Some(&astrocyte), &watch, REMOTE_PROVIDERS_WATCH_OPERATION).is_err());
    let outcome = serve_watch(
        None,
        Some(&astrocyte),
        &watch,
        |_| async { panic!("refused caller emitted") },
        std::future::pending(),
        Duration::ZERO,
        crate::devices_watch::SIGNALLED_BACKSTOP,
    )
    .await;
    assert_eq!(
        refusal(outcome),
        json!({"code":"fed_not_authorized", "message":"remote providers require reserved:prefrontal"})
    );
}

#[tokio::test(start_paused = true)]
async fn remote_providers_watch_tracks_reexports_and_rename_not_reachability() {
    use std::sync::Mutex;
    let revision = Arc::new(Mutex::new(Revision::default()));
    let state = Arc::new(Mutex::new((vec!["aft"], "Fixture desktop", false)));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn({
        let state = Arc::clone(&state);
        let revision = Arc::clone(&revision);
        let stop = stop.clone();
        async move {
            crate::devices_watch::run_with_key(
                || {
                    let (modules, name, reachable) = state.lock().unwrap().clone();
                    let mut row = computer(&"11".repeat(16), None, name, &modules);
                    row.reachable = reachable;
                    let snapshot = revision.lock().unwrap().snapshot(vec![row]);
                    async { Ok(snapshot) }
                },
                |body| {
                    let sent = tx.send(body).is_ok();
                    async move { sent }
                },
                stop.cancelled(),
                crate::devices_watch::NOTICE_INTERVAL,
                change_key,
            )
            .await
        }
    });
    let first = next_snapshot(&mut rx).await;
    assert_eq!(first["version"], "1");
    state.lock().unwrap().2 = true;
    tokio::time::advance(crate::devices_watch::NOTICE_INTERVAL * 2).await;
    tokio::task::yield_now().await;
    assert!(rx.try_recv().is_err(), "reachability alone must not emit");
    assert_eq!(revision.lock().unwrap().version, 1);
    state.lock().unwrap().0.push("occipital");
    tokio::time::advance(crate::devices_watch::NOTICE_INTERVAL).await;
    let added = next_snapshot(&mut rx).await;
    assert_eq!(added["version"], "2");
    assert_eq!(
        added["computers"][0]["modules"],
        json!(["aft", "occipital"])
    );
    assert_eq!(added["computers"][0]["reachable"], true);
    state.lock().unwrap().0.remove(0);
    tokio::time::advance(crate::devices_watch::NOTICE_INTERVAL).await;
    let removed = next_snapshot(&mut rx).await;
    assert_eq!(removed["version"], "3");
    assert_eq!(removed["computers"][0]["modules"], json!(["occipital"]));
    state.lock().unwrap().1 = "Fixture renamed desktop";
    tokio::time::advance(crate::devices_watch::NOTICE_INTERVAL).await;
    let renamed = next_snapshot(&mut rx).await;
    assert_eq!(renamed["version"], "4");
    assert_eq!(renamed["computers"][0]["name"], "Fixture renamed desktop");
    tokio::time::advance(crate::devices_watch::NOTICE_INTERVAL).await;
    tokio::task::yield_now().await;
    assert!(
        rx.try_recv().is_err(),
        "unchanged inventory must not emit twice"
    );
    stop.cancel();
    assert!(matches!(task.await.unwrap(), HandlerOutcome::Streamed));
}

#[tokio::test]
async fn remote_providers_vectors() {
    let request = request(REMOTE_PROVIDERS_READ_OPERATION);
    let prefrontal = caller("prefrontal");
    assert!(check_request(Some(&prefrontal), &request, REMOTE_PROVIDERS_READ_OPERATION).is_ok());
    let retired = caller("prefrontal-core");
    let desktop = || {
        computer(
            &"11".repeat(16),
            Some(&"aa".repeat(16)),
            "Fixture desktop",
            &["occipital", "aft"],
        )
    };
    let mut revision = Revision::default();
    let no_away = revision.snapshot(vec![desktop()]);
    let mut away = desktop();
    away.away_since_ms = Some("1735689600000".into());
    let away = revision.snapshot(vec![away]);
    let mut back = desktop();
    back.reachable = true;
    let back = revision.snapshot(vec![back]);
    let mut not_known = Revision::default();
    let mut unknown = computer(
        &"11".repeat(16),
        Some(&"aa".repeat(16)),
        "Fixture desktop",
        &[],
    );
    unknown.modules_known = Some(false);
    let unknown = not_known.snapshot(vec![unknown]);
    let known = not_known.snapshot(vec![desktop()]);
    let added = json!({"cases":[
        {"name":"modules-not-known", "caller":"reserved:astrocyte", "request":request, "reply":unknown},
        {"name":"modules-known-again", "caller":"reserved:astrocyte", "request":request, "reply":known},
        {"name":"not-ready", "caller":"reserved:astrocyte", "request":request, "refusal":refusal(not_looked_yet())}
    ]});
    let generated = json!({"cases":[
        {"name":"empty", "caller":"reserved:prefrontal", "request":request, "reply":Revision::default().snapshot(vec![])},
        {"name":"one-computer", "caller":"reserved:prefrontal", "request":request, "reply":no_away},
        {"name":"one-computer-away", "caller":"reserved:prefrontal", "request":request, "reply":away},
        {"name":"one-computer-back", "caller":"reserved:prefrontal", "request":request, "reply":back},
        {"name":"two-computers-one-unbound", "caller":"reserved:prefrontal", "request":request, "reply":Revision::default().snapshot(vec![computer(&"22".repeat(16), None, "Fixture laptop", &["aft"]),desktop()])},
        {"name":"refused-caller", "caller":"direct", "request":request, "refusal":refusal(handle_value(None, Some(&Principal::Direct), &request).await)},
        {"name":"retired-caller", "caller":"reserved:prefrontal-core", "request":request, "refusal":refusal(handle_value(None, Some(&retired), &request).await)}
    ]});
    for (folder, name, generated) in [
        ("remote-providers-v1", "cases-v1.3.json", generated),
        ("remote-providers-v1.4", "cases.json", added),
    ] {
        let generated = format!("{}\n", serde_json::to_string_pretty(&generated).unwrap());
        if let Some(root) = std::env::var_os("CK_REGENERATE_REMOTE_PROVIDERS_VECTORS") {
            let root = std::path::PathBuf::from(root).join(folder);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join(name), generated).unwrap();
        } else {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors");
            assert_eq!(
                std::fs::read_to_string(root.join(folder).join(name)).unwrap(),
                generated,
                "{folder}"
            );
        }
    }
}
