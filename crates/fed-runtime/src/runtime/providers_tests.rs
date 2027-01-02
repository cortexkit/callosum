// What of a peer's newest list goes to the daemon in place, and what has to
// wait for a new registration.

use super::*;
use serde_json::json;

fn remote_module(module: serde_json::Value) -> Arc<RemoteModule> {
    let mut module = module;
    module["module_id"] = json!("files");
    module["module_version"] = json!("1");
    let body = serde_json::to_vec(&json!({ "modules": [module] })).unwrap();
    let mut modules = fed_core::catalog::translate_snapshot(
        &body,
        CatalogNegotiation {
            subscriptions: true,
        },
    )
    .unwrap();
    Arc::new(modules.pop().unwrap())
}

fn module(tools: &[(&str, &str)], operations: &[(&str, &str, bool)]) -> serde_json::Value {
    let mut module = json!({ "concurrency": "serial" });
    if !tools.is_empty() {
        module["tools"] = tools
            .iter()
            .map(|(name, mode)| json!({"name": name, "execution_mode": mode, "schema": {}}))
            .collect();
    }
    if !operations.is_empty() {
        let operations: Vec<_> = operations
            .iter()
            .map(|(name, kind, watch)| {
                let mut operation = json!({"name": name, "kind": kind});
                if *watch {
                    operation["delivery"] = json!("watch");
                }
                operation
            })
            .collect();
        module["management"] = json!({ "operations": operations });
    }
    module
}

/// The names in a list, as `tool:<name>` and `operation:<name>`.
fn names(roles: &[ProviderRole]) -> Vec<String> {
    roles
        .iter()
        .flat_map(|role| match role {
            ProviderRole::ToolProvider { tools, .. } => tools
                .iter()
                .map(|tool| format!("tool:{}", tool.name))
                .collect::<Vec<_>>(),
            ProviderRole::ManagementSurface { operations, .. } => operations
                .iter()
                .map(|operation| format!("operation:{}", operation.name))
                .collect(),
            other => panic!("unexpected role {other:?}"),
        })
        .collect()
}

struct Registration {
    catalog: Arc<ProviderCatalog>,
    daemon: Arc<FakeDaemonLists>,
    settings: watch::Sender<Option<crate::settings::Settings>>,
}

impl Registration {
    fn new(tools_enabled: bool, module: serde_json::Value) -> Self {
        let module = remote_module(module);
        let mut manifest = reexport_manifest("peer", &module);
        if !tools_enabled {
            hide_remote_tools(&mut manifest.provides);
        }
        let (settings, receiver) = watch::channel(None);
        let daemon = Arc::new(FakeDaemonLists::default());
        let catalog = ProviderCatalog::new(
            Box::new(FakeProviderModuleHandle::new(
                &manifest,
                Arc::clone(&daemon),
            )),
            Some(receiver),
            ProviderCatalogState {
                registered: RegisteredList::new(&manifest, &module),
                peer: ManifestList(module),
                published_tools_enabled: tools_enabled,
            },
        );
        let registration = Self {
            catalog,
            daemon,
            settings,
        };
        registration.switch_tools(tools_enabled);
        registration
    }

    fn switch_tools(&self, enabled: bool) {
        let mut settings = crate::settings::Settings::default();
        settings.live.access.remote_tools_enabled = enabled;
        self.settings.send_replace(Some(settings));
    }

    /// Send this list, and return whether the registration carries all of it.
    /// The fake daemon refuses what the real one refuses.
    async fn takes(&self, module: serde_json::Value) -> bool {
        let list = ManifestList(remote_module(module));
        let whole = self.catalog.carries(&list).await;
        self.catalog.update(list).await.unwrap();
        whole
    }

    fn listed(&self) -> Vec<String> {
        names(self.daemon.lists.lock().unwrap().last().unwrap())
    }
}

#[tokio::test]
async fn an_update_leaves_out_what_the_daemon_holds_fixed() {
    let tools = [("read", "pure"), ("write", "mutating")];
    let operations = [
        ("get", "query", false),
        ("set", "mutate", false),
        ("follow", "query", true),
    ];
    let kept = ["tool:read", "tool:write"];
    let all = [
        "tool:read",
        "tool:write",
        "operation:get",
        "operation:set",
        "operation:follow",
    ];
    // Each case: the new list, whether it goes in place as a whole, and what
    // the daemon lists then.
    let cases: Vec<(&str, serde_json::Value, bool, Vec<&str>)> = vec![
        ("the same", module(&tools, &operations), true, all.to_vec()),
        (
            "a new tool and a new operation",
            module(
                &[tools[0], tools[1], ("search", "pure")],
                &[
                    operations[0],
                    operations[1],
                    operations[2],
                    ("list", "query", false),
                ],
            ),
            true,
            vec![
                "tool:read",
                "tool:write",
                "tool:search",
                "operation:get",
                "operation:set",
                "operation:follow",
                "operation:list",
            ],
        ),
        (
            "a tool and an operation gone",
            module(&tools[..1], &operations[..1]),
            true,
            vec!["tool:read", "operation:get"],
        ),
        (
            "a read that becomes a change, and the other way round",
            module(&[("read", "mutating"), ("write", "pure")], &operations),
            false,
            all[2..].to_vec(),
        ),
        (
            "a query that becomes a change, and the other way round",
            module(
                &tools,
                &[
                    ("get", "mutate", false),
                    ("set", "query", false),
                    operations[2],
                ],
            ),
            false,
            vec!["tool:read", "tool:write", "operation:follow"],
        ),
        (
            "an operation that becomes a watch, and the other way round",
            module(
                &tools,
                &[
                    ("get", "query", true),
                    operations[1],
                    ("follow", "query", false),
                ],
            ),
            false,
            vec!["tool:read", "tool:write", "operation:set"],
        ),
        (
            "a new watch",
            module(
                &tools,
                &[
                    operations[0],
                    operations[1],
                    operations[2],
                    ("follow_more", "query", true),
                ],
            ),
            false,
            all.to_vec(),
        ),
        (
            "no operations any more",
            module(&tools, &[]),
            false,
            kept.to_vec(),
        ),
    ];
    for (case, list, whole, listed) in cases {
        let registration = Registration::new(true, module(&tools, &operations));
        assert_eq!(registration.takes(list).await, whole, "{case}");
        assert_eq!(registration.listed(), listed, "{case}");
        // What was left out comes back when the list is as it was.
        assert!(
            registration.takes(module(&tools, &operations)).await,
            "{case}"
        );
        assert_eq!(registration.listed(), all, "{case}");
    }

    // A role that the registration doesn't have is left out as well.
    let registration = Registration::new(true, module(&tools, &[]));
    assert!(!registration.takes(module(&tools, &operations)).await);
    assert_eq!(registration.listed(), kept);
}

#[tokio::test]
async fn a_removed_name_keeps_its_kind_for_as_long_as_the_registration_lives() {
    let both = [("read", "pure"), ("search", "pure")];
    let registration = Registration::new(true, module(&both, &[]));
    assert!(registration.takes(module(&both[..1], &[])).await);
    assert!(
        !registration
            .takes(module(&[both[0], ("search", "mutating")], &[]))
            .await
    );
    assert_eq!(registration.listed(), ["tool:read"]);
    // The same for a name that came with an update.
    assert!(
        registration
            .takes(module(&[both[0], ("write", "mutating")], &[]))
            .await
    );
    assert!(
        !registration
            .takes(module(&[both[0], ("write", "pure")], &[]))
            .await
    );
    assert_eq!(registration.listed(), ["tool:read"]);
}

/// The daemon knows only the kinds that it was sent. A tool that was hidden all
/// the time can still change its kind.
#[tokio::test]
async fn the_switch_that_hides_tools_shows_the_newest_list_again() {
    let registration = Registration::new(false, module(&[("read", "pure")], &[]));
    assert_eq!(registration.listed(), Vec::<String>::new());
    assert!(
        registration
            .takes(module(&[("read", "mutating"), ("search", "pure")], &[]))
            .await
    );
    assert_eq!(registration.listed(), Vec::<String>::new());

    registration.switch_tools(true);
    registration.catalog.update_visibility().await.unwrap();
    assert_eq!(registration.listed(), ["tool:read", "tool:search"]);

    // Now the daemon has seen the kind, also while the tools are hidden again.
    registration.switch_tools(false);
    registration.catalog.update_visibility().await.unwrap();
    assert!(
        !registration
            .takes(module(&[("read", "pure"), ("search", "pure")], &[]))
            .await
    );
    registration.switch_tools(true);
    registration.catalog.update_visibility().await.unwrap();
    assert_eq!(registration.listed(), ["tool:search"]);
}
