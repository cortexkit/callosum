// What a session does with the version that the other side names in its hello. Included next to
// the tests of the other facts that a hello announces, whose nodes it uses.
use super::*;
use fed_core::session::encode_hello;

/// The remote's ordinary hello with `app_version` set to this.
fn hello_naming(member: Option<serde_json::Value>) -> RemoteHello {
    let mut hello: serde_json::Value = serde_json::from_slice(&encode_hello(
        &remote_params(),
        &HelloAnnouncement::default(),
    ))
    .unwrap();
    if let Some(member) = member {
        hello["app_version"] = member;
    }
    RemoteHello::Raw(serde_json::to_vec(&hello).unwrap())
}

fn named(version: &str, build: &str) -> Option<serde_json::Value> {
    Some(serde_json::json!({"version": version, "build": build}))
}

/// A node that is paired with one device of this class.
fn node_with(tag: &str, class: DeviceClass) -> (Node, ConnectionManager, DeviceKeypair) {
    let remote = DeviceKeypair::generate().unwrap();
    let mut node = node(tag, None, &[(remote.public(), None)]);
    let manager = node.manager_for(remote.public());
    node.set_class(remote.public(), class);
    (node, manager, remote)
}

fn shown(node: &Node) -> serde_json::Value {
    node.runtime.devices_read().unwrap()["devices"][0]["app_version"].clone()
}

#[tokio::test]
async fn a_session_stores_the_app_version_of_phones_and_apps_but_not_of_computers() {
    for class in [
        DeviceClass::Phone,
        DeviceClass::Sim,
        DeviceClass::App,
        DeviceClass::Computer,
    ] {
        let (node, manager, remote) = node_with("app-version-class", class);
        let before = unix_now_ms();
        let mark = crate::rdv_control::install_test_logger();
        let hello = hello_naming(named("1.1", "553"));
        assert!(session(&manager, &node.keypair, &remote, hello).await.0);
        let line = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .map(|record| record.message)
            .find(|line| {
                line.contains("settled the features")
                    && line.contains(&remote.public().fingerprint())
            })
            .unwrap();
        let (shown, app) = (shown(&node), class != DeviceClass::Computer);
        assert_eq!(
            line.contains(" app_version=1.1 app_build_version=553 "),
            app,
            "{line}"
        );
        assert_eq!(line.contains("app_version"), app, "{line}");
        if app {
            assert_eq!(
                (&shown["version"], &shown["build"]),
                (&"1.1".into(), &"553".into())
            );
            let seen = shown["seen_ms"].as_u64().unwrap();
            assert!((before..=unix_now_ms()).contains(&seen));
        } else {
            assert!(shown.is_null(), "{shown}");
        }
        node.stop();
    }
}

#[tokio::test]
async fn a_hello_without_a_usable_app_version_keeps_the_stored_one_and_the_session() {
    let (node, manager, remote) = node_with("app-version-kept", DeviceClass::Phone);
    let hello = hello_naming(named("1.1", "553"));
    assert!(session(&manager, &node.keypair, &remote, hello).await.0);
    let stored = shown(&node);
    assert_eq!(stored["build"], "553");
    for member in [
        None,
        Some(serde_json::json!(null)),
        Some(serde_json::json!("1.2 (600)")),
        named("1.2", ""),
        named("1.2 beta", "600"),
    ] {
        let hello = hello_naming(member.clone());
        let (prepared, _) = session(&manager, &node.keypair, &remote, hello).await;
        assert!(prepared, "{member:?}");
        assert_eq!(shown(&node), stored, "{member:?}");
    }
    let hello = hello_naming(named("1.2", "600"));
    assert!(session(&manager, &node.keypair, &remote, hello).await.0);
    assert_eq!(shown(&node)["build"], "600");
    node.stop();
}

#[tokio::test]
async fn a_failed_write_of_the_app_version_is_logged_and_the_session_goes_on() {
    let (node, manager, remote) = node_with("app-version-failed", DeviceClass::App);
    rusqlite::Connection::open(store_path(&node.root))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_app_version BEFORE INSERT ON app_versions
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )
        .unwrap();
    let mark = crate::rdv_control::install_test_logger();
    let hello = hello_naming(named("1.1", "553"));
    assert!(session(&manager, &node.keypair, &remote, hello).await.0);
    assert!(crate::rdv_control::test_records_since(mark)
        .iter()
        .any(|record| record.level == tracing::Level::WARN
            && record.message.contains("could not store the app version")
            && record.message.contains(&remote.public().fingerprint())));
    assert!(shown(&node).is_null());
    node.stop();
}
