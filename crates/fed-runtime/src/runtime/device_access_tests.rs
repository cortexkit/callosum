use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::subc::{tests::phone_catalog_script_modules, ModulePhoneDeclaration, PhoneOperation};
use subc_control::CatalogEntry;
use subc_protocol::manifest::{
    Concurrency, ExecutionMode, ManagementOperation, ManagementOperationKind, OperationGroup,
    ProviderRole, Tool,
};
use tokio::time::timeout;

struct Fixture {
    inventory: InventoryFixture,
    key: PublicKey,
    proof: Arc<ReleaseProof>,
    cases: Vec<Value>,
}

impl Fixture {
    fn new() -> Self {
        let key = PublicKey::from_hex(&"42".repeat(32)).unwrap();
        let inventory = InventoryFixture::new("device-access-vectors", key);
        let path = inventory.store_root.as_ref().unwrap().join("store.db");
        Self::pair(&path, key);
        let entry = inventory.shared.store.roster_entry(key).unwrap().unwrap();
        inventory.runtime.publish_roster_entry_startup(key, entry);
        let proof = Arc::new(ReleaseProof::new(false));
        inventory.shared.health.track_release_build(key, &proof);
        Self {
            inventory,
            key,
            proof,
            cases: Vec::new(),
        }
    }

    fn pair(path: &std::path::Path, key: PublicKey) {
        crate::store::rdv_cli_begin_pairing_ceremony_for_machine(
            path,
            key,
            unix_now_ms() + 30_000,
            None,
        )
        .unwrap();
        assert_eq!(
            crate::store::rdv_cli_confirm_pairing_ceremony_for_device(path, key, None, "phone")
                .unwrap(),
            crate::store::RdvPairingConfirmationOutcome::Granted
        );
    }

    fn install(&self, new_requirement: bool) {
        use fed_core::catalog::{LocalModule, LocalTool, WireConcurrency};
        let mut local = LocalCatalog {
            outbound_projection_revision: None,
            generation: 1,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            modules: vec![LocalModule {
                provides: Vec::new(),
                module_id: "remote".into(),
                module_version: "1".into(),
                concurrency: Some(WireConcurrency::Serial),
                management: None,
                tools: [
                    "read",
                    "write",
                    "publish",
                    "future",
                    "unavailable",
                    "outside",
                ]
                .into_iter()
                .map(|name| LocalTool {
                    name: name.into(),
                    description: None,
                    execution_mode: WireExecutionMode::Pure,
                    schema: json!({"type":"object"}).into(),
                })
                .collect(),
                management_concurrency: WireConcurrency::Serial,
                operation_delivery: Default::default(),
                operation_payload: Default::default(),
            }],
        };
        local.phone_declarations = Arc::new(BTreeMap::from([(
            "remote".into(),
            ModulePhoneDeclaration {
                module_name: "Notes".into(),
                incarnation: Some("fixture-daemon".into()),
                spawn: Some(7),
                effective_digest: Some("b".repeat(64)),
                management_descriptions: BTreeMap::new(),
                unread: false,
                operations: ["publish", "future", "unavailable"]
                    .into_iter()
                    .map(|name| {
                        (
                            (PhoneOperationSurface::Tool, name.into()),
                            PhoneOperation {
                                audiences: crate::subc::PhoneAudiences::from([
                                    PhoneAudience::Phone,
                                ]),
                                ..PhoneOperation::default()
                            },
                        )
                    })
                    .collect(),
            }
            .into(),
        )]));
        let mut facts = catalog_facts(&local);
        let notes = facts.get_mut("remote").unwrap();
        notes.groups.insert(
            "editing".into(),
            GroupFacts {
                title: "Edit notes".into(),
                description: Some("Make changes to notes on this computer.".into()),
            },
        );
        let req = |name: &str| Requirement {
            module: "remote".into(),
            surface: Some(Surface::Tool),
            name: name.into(),
        };
        for (name, title, group, kind, requires) in [
            ("read", "Read notes", None, Kind::Read, vec![]),
            (
                "write",
                "Write notes",
                Some("editing"),
                Kind::Change,
                if new_requirement {
                    vec![req("read"), req("future")]
                } else {
                    vec![req("read")]
                },
            ),
            (
                "publish",
                "Publish notes",
                Some("editing"),
                Kind::Change,
                vec![req("write")],
            ),
            ("future", "Read drafts", None, Kind::Read, vec![]),
            (
                "unavailable",
                "Move notes",
                None,
                Kind::Change,
                vec![
                    req("outside"),
                    Requirement {
                        module: "missing".into(),
                        surface: None,
                        name: "search".into(),
                    },
                ],
            ),
        ] {
            let operation = notes
                .operations
                .get_mut(&(Surface::Tool, name.into()))
                .unwrap();
            operation.title = Some(title.into());
            operation.group = group.map(str::to_owned);
            operation.kind = Some(kind);
            operation.requires = requires;
        }
        self.inventory
            .shared
            .sharing
            .install_access_catalog_with_facts(&local, facts);
    }

    fn request(&self, method: &str, mut params: Value) -> Value {
        params["fingerprint"] = json!(self.key.fingerprint());
        json!({"method": method, "params": params})
    }

    async fn call(&mut self, label: &str, method: &str, params: Value) -> Value {
        let request = self.request(method, params);
        let output = handle_with(
            Some(&self.inventory.runtime),
            Some(&Principal::Direct),
            &request,
            true,
            |_| async { Ok(()) },
        )
        .await;
        let reply = match output {
            HandlerOutcome::Response(body) => {
                json!({"body": serde_json::from_slice::<Value>(&body).unwrap()})
            }
            HandlerOutcome::Error { code, message } => {
                json!({"error":{"code":code,"message":message}})
            }
            other => panic!("unexpected outcome: {other:?}"),
        };
        let mut published = reply.clone();
        // The published examples predate the preview's new confirmation hint.
        if method == PREVIEW {
            if let Some(body) = published.get_mut("body").and_then(Value::as_object_mut) {
                body.remove("asks");
            }
        }
        self.cases
            .push(json!({"case":label,"request":request,"reply":published}));
        reply
    }

    async fn read(&mut self, label: &str) -> Value {
        self.call(label, READ, json!({})).await["body"].clone()
    }

    fn revision(&self) -> u64 {
        self.inventory
            .shared
            .store
            .device_access_choices(self.key)
            .unwrap()
            .unwrap()
            .revision
    }

    async fn save(&mut self, label: &str, changes: Vec<Value>) -> Value {
        self.call(
            label,
            SAVE,
            json!({"revision":self.revision(),"request_id":label,"changes":changes}),
        )
        .await["body"]
            .clone()
    }

    async fn reset(&mut self, label: &str) -> Value {
        self.call(
            label,
            RESET,
            json!({"revision":self.revision(),"request_id":label}),
        )
        .await["body"]
            .clone()
    }

    async fn preview(&mut self, label: &str, changes: Vec<Value>) -> Value {
        self.call(
            label,
            PREVIEW,
            json!({"revision":self.revision(),"changes":changes}),
        )
        .await["body"]
            .clone()
    }
}

fn operation(name: &str, enabled: bool) -> Value {
    json!({"module":"remote","surface":"tool","name":name,"enabled":enabled})
}

fn access_outcome(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Response(body) => {
            json!({"body": serde_json::from_slice::<Value>(&body).unwrap()})
        }
        HandlerOutcome::Error { code, message } => json!({"error":{"code":code,"message":message}}),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"error":{"code":code,"message":message,"detail":detail}}),
        other => panic!("unexpected outcome: {other:?}"),
    }
}

fn unexpected_prompt(
    summary: confirmation::Question,
) -> std::future::Ready<Result<(), OperatorConfirmError>> {
    panic!("unexpected question: {}", summary.english())
}

#[tokio::test]
async fn device_access_confirmation_vectors() {
    let f = Fixture::new();
    f.proof.store(true, Ordering::Release);
    f.install(false);
    let runtime = &f.inventory.runtime;
    let direct = Some(&Principal::Direct);
    let off = f.request(
        SAVE,
        json!({"revision":f.revision(),"request_id":"off","changes":[operation("publish",false)]}),
    );
    assert!(matches!(
        handle_with(Some(runtime), direct, &off, true, unexpected_prompt).await,
        HandlerOutcome::Response(_)
    ));
    let revision = f.revision();
    let mut cases = Vec::new();
    for (enabled, label) in [(true, "reenable_preview"), (false, "disable_preview")] {
        let request = f.request(
            PREVIEW,
            json!({"revision":revision,"changes":[operation("publish",enabled)]}),
        );
        let reply = access_outcome(
            handle_with(Some(runtime), direct, &request, true, unexpected_prompt).await,
        );
        assert_eq!(reply["body"]["asks"], enabled);
        cases.push(json!({"case":label,"request":request,"reply":reply}));
    }
    let changes = [operation("publish", true), operation("future", false)];
    let enable = |request_id| {
        f.request(
            SAVE,
            json!({"revision":revision,"request_id":request_id,"changes":changes}),
        )
    };
    for (label, refusal, reason) in [
        ("declined", OperatorConfirmError::Declined, "declined"),
        (
            "no_surface",
            OperatorConfirmError::PresenceUnavailable,
            "unavailable",
        ),
    ] {
        let request = enable(label);
        let reply = access_outcome(
            handle_with(Some(runtime), direct, &request, true, |summary| {
                assert_eq!(
                    summary.english(),
                    "Let \"phone\" do this again here: Publish notes?"
                );
                std::future::ready(Err(refusal))
            })
            .await,
        );
        assert_eq!(reply["error"]["code"], confirmation::REFUSED);
        assert_eq!(reply["error"]["detail"]["reason"], reason);
        assert_eq!(f.revision(), revision);
        cases.push(json!({"case":label,"request":request,"reply":reply}));
    }
    let request = enable("declined");
    let approved = access_outcome(
        handle_with(Some(runtime), direct, &request, true, |summary| {
            assert_eq!(
                summary.english(),
                "Let \"phone\" do this again here: Publish notes?"
            );
            std::future::ready(Ok(()))
        })
        .await,
    );
    assert_eq!(row(&approved["body"]["access"], "publish")["state"], "on");
    assert_eq!(row(&approved["body"]["access"], "future")["state"], "off");
    let replay =
        access_outcome(handle_with(Some(runtime), direct, &request, true, unexpected_prompt).await);
    assert_eq!(replay, approved);
    assert_eq!(f.revision(), revision + 1);

    let reset = f.request(
        RESET,
        json!({"revision": f.revision(), "request_id":"timed_out"}),
    );
    let timed_out = access_outcome(
        handle_with(Some(runtime), direct, &reset, true, |summary| {
            assert_eq!(
                summary.english(),
                "Give \"phone\" back everything that was switched off here (1 action)?"
            );
            std::future::ready(Err(OperatorConfirmError::PresenceTimedOut))
        })
        .await,
    );
    assert_eq!(timed_out["error"]["code"], confirmation::REFUSED);
    assert_eq!(timed_out["error"]["detail"]["reason"], "timed_out");
    assert_eq!(f.revision(), revision + 1);
    cases.push(json!({"case":"timed_out","request":reset,"reply":timed_out}));
    let approved = access_outcome(
        handle_with(Some(runtime), direct, &reset, true, |summary| {
            assert_eq!(
                summary.english(),
                "Give \"phone\" back everything that was switched off here (1 action)?"
            );
            std::future::ready(Ok(()))
        })
        .await,
    );
    assert_eq!(row(&approved["body"]["access"], "future")["state"], "on");

    vector_file("1.6", "confirmation", cases);
}

#[tokio::test]
async fn device_access_a_batch_that_only_narrows_does_not_ask() {
    let f = Fixture::new();
    f.proof.store(true, Ordering::Release);
    f.install(false);
    let changes = json!([{"module":"remote","enabled":false},operation("publish",true)]);
    let revision = f.revision();
    let preview = f.request(PREVIEW, json!({"revision":revision,"changes":changes}));
    let save = f.request(
        SAVE,
        json!({"revision":revision,"request_id":"just-narrowing","changes":changes}),
    );
    let runtime = &f.inventory.runtime;
    let direct = Some(&Principal::Direct);
    let preview = access_outcome(
        handle_with(Some(runtime), direct, &preview, false, unexpected_prompt).await,
    );
    assert_eq!(preview["body"]["asks"], false);
    let saved =
        access_outcome(handle_with(Some(runtime), direct, &save, false, unexpected_prompt).await);
    assert_eq!(row(&saved["body"]["access"], "publish")["state"], "on");
    assert_eq!(row(&saved["body"]["access"], "future")["state"], "off");
    assert_eq!(f.revision(), revision + 1);
}

#[tokio::test]
async fn removing_the_last_off_choice_for_an_absent_module_asks_even_without_a_new_on_choice() {
    let mut f = Fixture::new();
    f.proof.store(true, Ordering::Release);
    f.install(false);
    let initial = f.request(SAVE, json!({"revision":f.revision(),"request_id":"initial-on","changes":[{"module":"later","enabled":true}]}));
    let direct = Some(&Principal::Direct);
    let result = handle_with(
        Some(&f.inventory.runtime),
        direct,
        &initial,
        false,
        unexpected_prompt,
    )
    .await;
    assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");

    // When the module was here, its saved on choice included a requirement
    // from another module. Turning it off while it is away cannot discard
    // that older choice; turning it on now only drops the last off choice.
    let db = rusqlite::Connection::open(f.inventory.store_root.as_ref().unwrap().join("store.db"))
        .unwrap();
    let old_on = json!({"change":{"module":"later","enabled":true},"also_on":[{"module":"remote","surface":"tool","name":"read"}]});
    assert_eq!(
        db.execute(
            "UPDATE device_access_choices SET choice = ?1",
            [old_on.to_string()]
        )
        .unwrap(),
        1
    );
    f.save(
        "off-while-away",
        vec![json!({"module":"later","enabled":false})],
    )
    .await;
    let saved = || {
        f.inventory
            .shared
            .store
            .device_access_choices(f.key)
            .unwrap()
            .unwrap()
    };
    assert_eq!(saved().choices.len(), 2);
    let revision = f.revision();
    let runtime = &f.inventory.runtime;
    let changes = json!([{"module":"later","enabled":true}]);
    let preview = f.request(PREVIEW, json!({"revision":revision,"changes":changes}));
    let future = f.request(
        SAVE,
        json!({"revision":revision,"request_id":"future-module","changes":changes}),
    );
    let preview =
        access_outcome(handle_with(Some(runtime), direct, &preview, true, unexpected_prompt).await);
    assert_eq!(preview["body"]["asks"], true);
    let blocked =
        access_outcome(handle_with(Some(runtime), direct, &future, false, unexpected_prompt).await);
    assert_eq!(blocked["error"]["code"], "fed_app_only");
    let refused = access_outcome(
        handle_with(Some(runtime), direct, &future, true, |summary| {
            assert_eq!(
                summary.english(),
                "Let \"phone\" use these actions here when they become available?"
            );
            std::future::ready(Err(OperatorConfirmError::Declined))
        })
        .await,
    );
    assert_eq!(refused["error"]["code"], confirmation::REFUSED);
    assert_eq!(f.revision(), revision);
    let approved = handle_with(Some(runtime), direct, &future, true, |_| async { Ok(()) }).await;
    assert!(
        matches!(approved, HandlerOutcome::Response(_)),
        "{approved:?}"
    );
    let choices = saved().choices;
    assert_eq!(choices.len(), 1);
    assert_eq!(serde_json::to_value(&choices[0]).unwrap(), old_on);
}

#[tokio::test]
async fn device_access_confirmation_cannot_widen_against_a_changed_catalog_or_revision() {
    let mut f = Fixture::new();
    f.proof.store(true, Ordering::Release);
    f.install(false);
    f.save(
        "off",
        vec![operation("publish", false), operation("future", false)],
    )
    .await;
    let revision = f.revision();
    let request = f.request(
        SAVE,
        json!({"revision":revision,"request_id":"on","changes":[operation("publish",true)]}),
    );
    let runtime = &f.inventory.runtime;
    let direct = Some(&Principal::Direct);
    let reply = access_outcome(
        handle_with(Some(runtime), direct, &request, true, |summary| {
            assert_eq!(
                summary.english(),
                "Let \"phone\" do this again here: Publish notes?"
            );
            // Write notes has a new requirement. Enabling Publish notes now also
            // enables Read drafts, which this question never named.
            f.install(true);
            std::future::ready(Ok(()))
        })
        .await,
    );
    assert_eq!(reply["error"]["code"], "fed_conflict");
    assert_eq!(f.revision(), revision);
    f.install(false);

    let other = f.request(
        SAVE,
        json!({"revision":revision,"request_id":"other","changes":[operation("read",false)]}),
    );
    let reply = access_outcome(
        handle_with(Some(runtime), direct, &request, true, |_| async {
            assert!(matches!(
                handle_with(Some(runtime), direct, &other, true, unexpected_prompt).await,
                HandlerOutcome::Response(_)
            ));
            Ok(())
        })
        .await,
    );
    assert_eq!(reply["error"]["code"], "fed_conflict");
    assert_eq!(f.revision(), revision + 1);
    let reply =
        access_outcome(handle_with(Some(runtime), direct, &request, true, unexpected_prompt).await);
    assert_eq!(reply["error"]["code"], "fed_conflict");
}

#[tokio::test]
async fn device_access_app_only_gates_enables_and_reset_without_changing_revision_on_refusal() {
    let f = Fixture::new();
    f.proof.store(true, Ordering::Release);
    f.install(false);
    f.inventory
        .apply_settings(json!({"devices":{"access_changes_from":"app_only"}}));
    let call = |method, params, from_app| {
        let value = f.request(method, params);
        let runtime = &f.inventory.runtime;
        let allowed = f
            .inventory
            .settings
            .access()
            .access_changes_from
            .allows_widening(from_app);
        async move {
            handle_with(
                Some(runtime),
                Some(&Principal::Direct),
                &value,
                allowed,
                |_| async {
                    assert!(
                        from_app,
                        "the app-only setting must refuse before prompting"
                    );
                    Ok(())
                },
            )
            .await
        }
    };
    let reply = call(SAVE, json!({"revision": f.revision(), "request_id":"off", "changes":[operation("publish", false)]}), false).await;
    let HandlerOutcome::Response(body) = reply else {
        panic!("{reply:?}");
    };
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(row(&value["access"], "publish")["state"], "off");
    let revision = f.revision();
    for (method, params) in [
        (
            SAVE,
            json!({"revision":revision,"request_id":"enable","changes":[operation("publish", true)]}),
        ),
        (RESET, json!({"revision":revision,"request_id":"reset"})),
    ] {
        let reply = call(method, params.clone(), false).await;
        assert!(
            matches!(&reply, HandlerOutcome::Error{code, ..} if code == "fed_app_only"),
            "{method}: {reply:?}"
        );
        assert_eq!(f.revision(), revision);
    }
    let reply = call(
        RESET,
        json!({"revision":revision,"request_id":"reset"}),
        true,
    )
    .await;
    let HandlerOutcome::Response(body) = reply else {
        panic!("{reply:?}")
    };
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(row(&value["access"], "publish")["state"], "on");
    assert_eq!(f.revision(), revision + 1);
    let reply = call(SAVE, json!({"revision":f.revision(),"request_id":"off-again","changes":[operation("publish", false)]}), false).await;
    assert!(matches!(reply, HandlerOutcome::Response(_)), "{reply:?}");
    let reply = call(SAVE, json!({"revision":f.revision(),"request_id":"enable","changes":[operation("publish", true)]}), true).await;
    assert!(matches!(reply, HandlerOutcome::Response(_)), "{reply:?}");
    let enabled = access_outcome(reply);
    let used_revision = f.revision() - 1;
    let reply = call(SAVE, json!({"revision":f.revision(),"request_id":"off-once-more","changes":[operation("publish",false)]}), false).await;
    assert!(matches!(reply, HandlerOutcome::Response(_)), "{reply:?}");
    let request = json!({"revision":used_revision,"request_id":"enable","changes":[operation("publish",true)]});
    let refused = call(SAVE, request.clone(), false).await;
    assert_eq!(access_outcome(refused)["error"]["code"], "fed_app_only");
    assert_eq!(access_outcome(call(SAVE, request, true).await), enabled);
}

fn operation_ref(name: &str) -> Value {
    json!({"module":"remote","surface":"tool","name":name})
}

fn module_row<'a>(access: &'a Value, module: &str) -> &'a Value {
    access["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["module"] == module)
        .unwrap_or_else(|| panic!("missing {module}: {access}"))
}

fn row<'a>(access: &'a Value, name: &str) -> &'a Value {
    let remote = module_row(access, "remote");
    remote["operations"]
        .as_array()
        .unwrap()
        .iter()
        .chain(
            remote["groups"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|group| group["operations"].as_array().unwrap()),
        )
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("missing {name}: {access}"))
}

fn vector_file(version: &str, name: &str, cases: Vec<Value>) {
    let path = format!("../../test-vectors/device-access-v{version}/{name}.json");
    let body = serde_json::to_string_pretty(&json!({"cases":cases})).unwrap() + "\n";
    if std::env::var_os("WRITE_DEVICE_ACCESS_VECTORS").is_some() {
        std::fs::write(path, body).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), body);
    }
}

fn catalog_entry(
    module: &str,
    display_name: &str,
    tools: &[&str],
    operations: &[&str],
) -> (CatalogEntry, CatalogEntry) {
    let mut roles = vec![ProviderRole::ManagementSurface {
        operations: operations
            .iter()
            .map(|&name| ManagementOperation {
                name: name.into(),
                kind: ManagementOperationKind::Mutate,
                description: Some(format!("Management operation: {name}")),
            })
            .collect(),
        config_schema: json!({"type":"object"}),
        concurrency: Concurrency::Serial,
        identity_scope: vec![],
        observability: vec![],
    }];
    if !tools.is_empty() {
        roles.push(ProviderRole::ToolProvider {
            tools: tools
                .iter()
                .map(|&name| Tool {
                    name: name.into(),
                    execution_mode: if name == "write" {
                        ExecutionMode::Mutating
                    } else {
                        ExecutionMode::Pure
                    },
                    description: Some(format!("Tool: {name}")),
                    schema: json!({"type":"object"}),
                })
                .collect(),
            concurrency: Concurrency::StatelessParallel,
            identity_scope: vec![],
            emits_push: false,
            sub_supervises: false,
        });
    }
    let mut plain = CatalogEntry::new(module, roles, vec![]);
    plain.display_name = Some(display_name.into());
    plain.incarnation = Some("fixture-daemon".into());
    plain.spawn = Some(7);
    plain.effective_declarations_digest = Some("b".repeat(64));
    let mut filtered = plain.clone();
    let phone_operations: Vec<_> = operations
        .iter()
        .map(|name| json!({"surface":"management","name":name,"audience":["phone"]}))
        .collect();
    let declaration = json!({"version":1,"phone_operations":phone_operations});
    filtered.effective_declarations = Some(BTreeMap::from([(
        "callosum".into(),
        declaration.as_object().unwrap().clone(),
    )]));
    (plain, filtered)
}

/// The declaration is written for the person who decides what a device may do; the
/// catalog's text is for programs. A tool can carry its title only there.
#[tokio::test]
async fn device_access_shows_the_text_declared_for_paired_devices_first() {
    let mut f = Fixture::new();
    f.proof.store(true, Ordering::Release);
    let (mut remote, mut filtered) =
        catalog_entry("remote", "Notes", &["search"], &["read", "write"]);
    remote.operation_titles = BTreeMap::from([
        ("read".into(), "Titled for everybody".into()),
        ("write".into(), "Write notes".into()),
    ]);
    let declaration = json!({"version": 1, "phone_operations": [
        {"surface": "tool", "name": "search", "audience": ["phone"],
            "title": "Search notes", "description": "Find a note by its words."},
        {"surface": "management", "name": "read", "audience": ["phone"],
            "title": "Read notes", "description": "Show your notes."},
        {"surface": "management", "name": "write", "audience": ["phone"]},
    ]});
    filtered.effective_declarations = Some(BTreeMap::from([(
        "callosum".into(),
        declaration.as_object().unwrap().clone(),
    )]));
    let (catalog, _server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![remote], Duration::ZERO),
        (Some("remote"), 1, vec![filtered], Duration::ZERO),
    ])
    .await;
    f.inventory
        .shared
        .sharing
        .install_access_catalog(&catalog.list().await.unwrap());
    let access = f.read("declared_text").await;
    for (name, title, description) in [
        ("search", "Search notes", "Find a note by its words."),
        ("read", "Read notes", "Show your notes."),
        ("write", "Write notes", "Management operation: write"),
    ] {
        let row = row(&access, name);
        assert_eq!(row["title"], title, "{name}");
        assert_eq!(row["description"], description, "{name}");
    }

    let renamed = [(f.key, "Ana's phone".into())];
    f.inventory.runtime.publish_paired_names(renamed);
    assert_eq!(f.read("renamed").await["name"], "Ana's phone");
}

#[tokio::test]
async fn device_access_catalog_metadata_drives_read_and_save() {
    let mut f = Fixture::new();
    f.proof.store(true, Ordering::Release);
    let (legacy, remote_filtered) = catalog_entry(
        "remote",
        "Notes",
        &["read", "write", "shadow"],
        &["write", "ambiguous", "missing", "draft.open", "shadow"],
    );
    let (media, media_filtered) = catalog_entry("media", "Media", &[], &["upload.begin"]);
    let mut modern = legacy.clone();
    modern.operation_titles = BTreeMap::from([("write".into(), "Write notes".into())]);
    modern.operation_groups = BTreeMap::from([
        (
            "later".into(),
            OperationGroup::new("Other actions", None, vec!["write".into()]),
        ),
        (
            "editing".into(),
            OperationGroup::new(
                "Edit notes",
                Some("Make changes to notes on this computer.".into()),
                vec!["write".into(), "unknown".into()],
            ),
        ),
    ]);
    modern.operation_requires = BTreeMap::from([
        (
            "write".into(),
            vec!["read".into(), "media/upload.begin".into()],
        ),
        ("ambiguous".into(), vec!["shadow".into()]),
        ("missing".into(), vec!["unknown".into()]),
    ]);
    let mut updated = modern.clone();
    updated
        .operation_requires
        .get_mut("write")
        .unwrap()
        .push("draft.open".into());
    let (catalog, server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![legacy, media.clone()], Duration::ZERO),
        (Some("remote"), 1, vec![remote_filtered], Duration::ZERO),
        (Some("media"), 1, vec![media_filtered], Duration::ZERO),
        (None, 2, vec![modern, media.clone()], Duration::ZERO),
        (None, 3, vec![updated, media], Duration::ZERO),
    ])
    .await;
    f.inventory
        .shared
        .sharing
        .install_access_catalog(&catalog.list().await.unwrap());
    let legacy = f.read("catalog_without_operation_metadata").await;
    let notes = module_row(&legacy, "remote");
    assert_eq!(notes["display_name"], "Notes");
    assert_eq!(notes["groups"], json!([]));
    for row in notes["operations"].as_array().unwrap() {
        assert!(row.get("title").is_none());
        assert_eq!(row["requires"], json!([]));
        assert_eq!(row["state"], "on");
    }

    f.inventory
        .shared
        .sharing
        .install_access_catalog(&catalog.list().await.unwrap());
    let access = f.read("catalog_with_operation_metadata").await;
    let notes = module_row(&access, "remote");
    assert_eq!(notes["groups"].as_array().unwrap().len(), 1);
    let group = &notes["groups"][0];
    assert_eq!(group["id"], "editing");
    assert_eq!(group["title"], "Edit notes");
    assert_eq!(
        group["description"],
        "Make changes to notes on this computer."
    );
    let members = group["operations"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    let upload = json!({"module":"media","surface":"management","name":"upload.begin"});
    for (member, surface, description) in [
        (&members[0], "management", "Management operation: write"),
        (&members[1], "tool", "Tool: write"),
    ] {
        assert_eq!(member["name"], "write");
        assert_eq!(member["surface"], surface);
        assert_eq!(member["title"], "Write notes");
        assert_eq!(member["description"], description);
        assert_eq!(member["requires"], json!([operation_ref("read"), upload]));
        assert_eq!(member["state"], "on");
    }
    assert_eq!(row(&access, "shadow")["surface"], "management");
    for (operation, requirement) in [("ambiguous", "shadow"), ("missing", "unknown")] {
        let row = row(&access, operation);
        assert_eq!(row["state"], "unavailable");
        assert_eq!(row["reason"], "requires_unavailable");
        assert_eq!(
            row["requires"],
            json!([{"module":"remote","surface":null,"name":requirement}])
        );
    }
    vector_file("1.1", "catalog-metadata", std::mem::take(&mut f.cases));

    let mut upload_off = upload.clone();
    upload_off["enabled"] = json!(false);
    let draft_off =
        json!({"module":"remote","surface":"management","name":"draft.open","enabled":false});
    let off = f
        .save(
            "turn_off_requirements",
            vec![upload_off, draft_off, operation("read", false)],
        )
        .await;
    assert_eq!(row(&off["access"], "write")["state"], "off");
    let changes = vec![operation("write", true)];
    let preview = f.preview("expand_on_save", changes.clone()).await;
    assert_eq!(preview["also_on"], json!([upload, operation_ref("read")]));
    let on = f.save("saved_expansion", changes).await;
    assert_eq!(
        module_row(&on["access"], "media")["operations"][0]["state"],
        "on"
    );
    assert_eq!(row(&on["access"], "read")["state"], "on");
    assert_eq!(row(&on["access"], "draft.open")["state"], "off");

    f.inventory
        .shared
        .sharing
        .install_access_catalog(&catalog.list().await.unwrap());
    let closed = f.read("new_metadata_never_enables_a_requirement").await;
    assert_eq!(row(&closed, "draft.open")["state"], "off");
    assert_eq!(module_row(&closed, "remote")["groups"][0]["state"], "off");
    server.await.unwrap();
}

#[tokio::test]
async fn device_access_layers_conflict_replay_and_reset_vectors() {
    let mut f = Fixture::new();
    let missing = f.read("module_not_running").await;
    assert_eq!(row(&missing, "read")["reason"], "module_not_running");
    for key in ["kind", "description", "title"] {
        assert_eq!(row(&missing, "read")[key], Value::Null);
    }
    f.install(false);
    let unproven = f.read("release_unproven_phone").await;
    assert_eq!(
        row(&unproven, "publish")["reason"],
        "release_build_required"
    );
    assert_eq!(row(&unproven, "write")["state"], "on");
    f.proof.store(true, Ordering::Release);
    let default = f.read("default_profile_all_on_proven_phone").await;
    assert_eq!(default["customized"], false);
    assert_eq!(default["modules"][0]["state"], "on");
    assert_eq!(row(&default, "publish")["state"], "on");
    assert_eq!(
        row(&default, "unavailable")["reason"],
        "requires_unavailable"
    );

    let module_off = json!({"module":"remote","enabled":false});
    let result = f.save("module_off", vec![module_off]).await;
    assert_eq!(result["access"]["modules"][0]["state"], "off");
    assert_eq!(f.reset("module_reset").await["access"]["customized"], false);

    let view_only = json!({"module":"remote","view_only":true,"enabled":true});
    assert_eq!(
        f.save("view_only", vec![view_only]).await["access"]["modules"][0]["view_only"],
        true
    );
    f.reset("view_reset").await;
    let group = json!({"module":"remote","group":"editing","enabled":false});
    let save = f.save("group_off", vec![group]).await;
    assert_eq!(save["access"]["modules"][0]["groups"][0]["state"], "off");
    f.reset("group_reset").await;

    let changes = vec![operation("read", false)];
    let before = f.revision();
    assert_eq!(
        f.preview("preview_dependents_off", changes.clone()).await["also_off"],
        json!([operation_ref("publish"), operation_ref("write")])
    );
    assert_eq!(f.revision(), before, "preview must not write");
    let off = f.save("operation_off", changes).await;
    assert_eq!(row(&off["access"], "publish")["state"], "off");
    let conflict = f
        .call(
            "conflict",
            SAVE,
            json!({"revision":before,"request_id":"conflict","changes":[operation("read",true)]}),
        )
        .await;
    assert_eq!(
        conflict["error"],
        json!({"code":"fed_conflict","message":"this device's access changed; read it again"})
    );
    assert_eq!(f.revision(), before + 1);

    let changes = vec![operation("publish", true)];
    assert_eq!(
        f.preview("preview_requirements_on", changes.clone()).await["also_on"],
        json!([operation_ref("read"), operation_ref("write")])
    );
    let on = f.save("operation_on", changes).await;
    assert_eq!(row(&on["access"], "read")["state"], "on");

    let replay = f
        .call(
            "replay_original_body",
            SAVE,
            json!({"revision":before,"request_id":"operation_off",
        "changes":[operation("write",true)]}),
        )
        .await;
    assert_eq!(
        replay["body"], off,
        "replay returns the original, not the current, body"
    );
    assert_eq!(f.revision(), before + 2);

    let changes = vec![operation("unavailable", true)];
    let preview = f.preview("preview_refused_enable", changes.clone()).await;
    let refused = json!([{"target":operation_ref("unavailable"),"reason":"requires_unavailable"}]);
    assert_eq!(
        preview,
        json!({"also_on":[],"also_off":[],"refused":refused,"asks":false})
    );
    let revision = f.revision();
    assert_eq!(f.save("refused_enable", changes).await["refused"], refused);
    assert_eq!(f.revision(), revision);

    let beyond = f
        .save("enable_outside_universe", vec![operation("outside", true)])
        .await;
    assert_eq!(beyond["refused"][0]["target"], operation_ref("outside"));
    assert_eq!(f.revision(), revision);
    let r = f
        .save("new_requirement_off", vec![operation("future", false)])
        .await;
    assert_eq!(row(&r["access"], "write")["state"], "on");
    f.install(true);
    let closed = f.read("new_requirement_fails_closed").await;
    assert_eq!(row(&closed, "future")["state"], "off");
    assert_eq!(row(&closed, "write")["state"], "off");
    assert_eq!(row(&closed, "publish")["state"], "off");
    let revision = f.revision();
    let reset = f.reset("reset").await;
    assert_eq!(reset["access"]["customized"], false);
    let replay = f
        .call(
            "reset_replay",
            RESET,
            json!({"revision":revision,"request_id":"reset"}),
        )
        .await;
    assert_eq!(replay["body"], reset);
    vector_file("1", "operations", f.cases);
}

#[tokio::test]
async fn device_access_watch_emits_full_bodies_on_catalog_and_choice_changes() {
    let mut f = Fixture::new();
    f.install(false);
    let request = f.request(WATCH, json!({}));
    let watch_request = request.clone();
    let runtime = Arc::clone(&f.inventory.runtime);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(2);
    let ended = CancellationToken::new();
    let cancel = ended.clone();
    let session = tokio::spawn(async move {
        watch(
            Some(&runtime),
            Some(&Principal::Direct),
            &watch_request,
            move |body| {
                let tx = tx.clone();
                async move { tx.send(body).await.is_ok() }
            },
            cancel.cancelled(),
        )
        .await
    });
    let mut cases = vec![json!({"request":request})];
    for label in ["initial", "choice_change", "catalog_change"] {
        if label == "choice_change" {
            let reply = f.save("watch_save", vec![operation("read", false)]).await;
            assert_eq!(row(&reply["access"], "read")["state"], "off");
        } else if label == "catalog_change" {
            f.install(true);
        }
        let body = timeout(Duration::from_secs(30), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let notice: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(notice, f.read(label).await);
        cases.push(json!({"notice":label,"body":notice}));
    }
    ended.cancel();
    assert!(matches!(session.await.unwrap(), HandlerOutcome::Streamed));
    vector_file("1", "watch", cases);
}

/// A burst of pairing signals costs at most two reads: the first change is
/// read at once and the rest of the burst is folded into one more read.
#[tokio::test]
async fn device_access_watch_folds_a_burst_of_pairing_signals_into_two_reads() {
    let f = Fixture::new();
    f.install(false);
    let watch_request = f.request(WATCH, json!({}));
    let runtime = Arc::clone(&f.inventory.runtime);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(2);
    let ended = CancellationToken::new();
    let cancel = ended.clone();
    let session = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move {
            watch(
                Some(&runtime),
                Some(&Principal::Direct),
                &watch_request,
                move |body| {
                    let tx = tx.clone();
                    async move { tx.send(body).await.is_ok() }
                },
                cancel.cancelled(),
            )
            .await
        }
    });
    timeout(Duration::from_secs(30), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let before = runtime.inventory_read_count();
    for _ in 0..50 {
        runtime.management_signals().pairing_changed();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Long enough for the folded read at the end of the notice interval.
    tokio::time::sleep(crate::devices_watch::NOTICE_INTERVAL + Duration::from_millis(500)).await;
    let reads = runtime.inventory_read_count() - before;
    assert!(
        (1..=2).contains(&reads),
        "{reads} reads for one burst of 50 signals"
    );
    ended.cancel();
    assert!(matches!(session.await.unwrap(), HandlerOutcome::Streamed));
}

#[tokio::test]
async fn two_device_access_watches_share_the_initial_read_for_one_device() {
    let mut f = Fixture::new();
    f.install(false);
    let runtime = Arc::clone(&f.inventory.runtime);
    let started = runtime.inventory_read_count();
    let mut sessions = Vec::new();
    for _ in 0..2 {
        let runtime = Arc::clone(&runtime);
        let request = f.request(WATCH, json!({}));
        let (send, receive) = mpsc::channel(2);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let task = tokio::spawn(async move {
            watch(
                Some(&runtime),
                Some(&Principal::Direct),
                &request,
                move |body| {
                    let send = send.clone();
                    async move { send.send(body).await.is_ok() }
                },
                cancel.cancelled(),
            )
            .await
        });
        sessions.push((receive, stop, task));
    }
    let mut notices = Vec::new();
    for (receive, _, _) in &mut sessions {
        notices.push(
            timeout(Duration::from_secs(30), receive.recv())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(notices[0], notices[1]);
    assert_eq!(runtime.inventory_read_count() - started, 1);

    // A change reaches both subscribers through one shared read. The shared
    // store-revision probe also reads once when it takes its first sample,
    // and when that lands relative to the first read depends on scheduling,
    // so allow it: shared reads stay at most 3 here (first read, that probe
    // read, the change), where one read per subscriber would be at least 4.
    f.save("shared-change", vec![operation("read", false)])
        .await;
    let mut changed = Vec::new();
    for (receive, _, _) in &mut sessions {
        let notice = timeout(Duration::from_secs(30), async {
            loop {
                let notice = receive.recv().await.unwrap();
                if notice != notices[0] {
                    break notice;
                }
            }
        })
        .await
        .expect("the change reaches every subscriber");
        changed.push(notice);
    }
    assert_eq!(changed[0], changed[1]);
    let reads = runtime.inventory_read_count() - started;
    assert!(
        (2..=3).contains(&reads),
        "both subscribers share each refresh read, got {reads} reads"
    );
    for (_, stop, task) in sessions {
        stop.cancel();
        assert!(matches!(task.await.unwrap(), HandlerOutcome::Streamed));
    }
}

#[tokio::test]
async fn a_second_identical_off_switch_does_not_append_or_advance_revision() {
    let mut f = Fixture::new();
    f.install(false);
    f.save("off-first", vec![operation("read", false)]).await;
    let choices = || {
        f.inventory
            .shared
            .store
            .device_access_choices(f.key)
            .unwrap()
            .unwrap()
    };
    let first = choices();
    let revision = first.revision;
    f.save("off-again", vec![operation("read", false)]).await;
    let repeated = f
        .inventory
        .shared
        .store
        .device_access_choices(f.key)
        .unwrap()
        .unwrap();
    assert_eq!(repeated.choices, first.choices);
    assert_eq!(repeated.revision, revision);
}

#[tokio::test]
async fn device_access_repair_fences_a_stale_desktop_revision() {
    let mut f = Fixture::new();
    f.install(false);
    let before = f.revision();
    let path = f.inventory.store_root.as_ref().unwrap().join("store.db");
    Fixture::pair(&path, f.key);
    assert!(f.revision() > before);
    let result = f
        .call(
            "stale",
            SAVE,
            json!({"revision":before,"request_id":"stale","changes":[operation("read",false)]}),
        )
        .await;
    assert_eq!(result["error"]["code"], "fed_conflict");
    assert_eq!(row(&f.read("new_pairing").await, "read")["state"], "on");
}

impl Fixture {
    /// A phone that is paired and away: no session is left to ask for a proof.
    fn away() -> Self {
        let mut f = Self::new();
        f.proof = Arc::default();
        f.install(false);
        f
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.inventory.store_root.as_ref().unwrap().join("store.db"))
            .unwrap()
    }

    /// Record an iPhone's proof on a connection of its own, as the pairing
    /// window does.
    fn record_app_attest(&self) {
        let changed = self
            .db()
            .execute(
                "UPDATE roster SET attest_public_key = zeroblob(65), attest_counter = 0,
                     build_class = 'production' WHERE peer_pubkey_hex = ?1",
                [self.key.to_hex()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    fn record_android(&self) {
        let (store, now) = (&self.inventory.shared.store, unix_now_ms());
        store.android_put_list_for_test(now, &["b2"]);
        assert_eq!(
            store.android_record_for_test(self.key, &crate::android_proof::fixture::passed(now)),
            crate::android_proof::ProofState::Accepted
        );
    }

    fn withdraw_android(&self) {
        use crate::android_proof::fixture::{list_json, SERIAL};
        let changes = self
            .inventory
            .shared
            .store
            .android_install_list_for_test(&list_json(&[SERIAL]), unix_now_ms())
            .unwrap();
        assert_eq!(changes.len(), 1);
    }
}

fn assert_offered(access: &Value, offered: bool, when: &str) {
    let publish = row(access, "publish");
    if offered {
        assert_eq!(publish["state"], "on", "{when}: {publish}");
    } else {
        assert_eq!(
            publish["reason"], "release_build_required",
            "{when}: {publish}"
        );
    }
}

#[tokio::test]
async fn device_access_of_a_phone_that_is_away_follows_its_pairings_proof() {
    for android in [false, true] {
        let mut f = Fixture::away();
        assert_offered(&f.read("none").await, false, "no proof");
        let record = |f: &Fixture| {
            if android {
                f.record_android();
            } else {
                f.record_app_attest();
            }
        };
        record(&f);
        assert_offered(&f.read("proven").await, true, "proven");

        let preview = f
            .preview("preview", vec![operation("publish", false)])
            .await;
        assert_eq!(preview["refused"], json!([]));
        assert_eq!(preview["also_off"], json!([]));
        let off = f.save("off", vec![operation("publish", false)]).await;
        assert_eq!(off["refused"], json!([]));
        assert_eq!(row(&off["access"], "publish")["state"], "off");
        assert_eq!(row(&f.read("off").await, "publish")["state"], "off");
        let on = f.save("on", vec![operation("publish", true)]).await;
        assert_eq!(row(&on["access"], "publish")["state"], "on");
        f.save("off-again", vec![operation("publish", false)]).await;
        assert_offered(&f.reset("reset").await["access"], true, "reset");

        if android {
            f.withdraw_android();
            assert_offered(&f.read("withdrawn").await, false, "withdrawn");
            f.record_android();
        }
        let path = f.inventory.store_root.as_ref().unwrap().join("store.db");
        Fixture::pair(&path, f.key);
        assert_offered(
            &f.read("earlier").await,
            false,
            "proof of an earlier pairing",
        );
        record(&f);
        assert_offered(&f.read("again").await, true, "proven again");
    }
}

/// An offers-only level is used on share routes, not as ordinary phone proof.
#[tokio::test]
async fn device_access_does_not_count_an_offers_only_level_as_phone_proof() {
    let mut f = Fixture::new();
    f.install(false);
    f.record_android();
    f.withdraw_android();
    assert!(f.proof.raise(ProofLevel::OffersOnly));
    assert_offered(&f.read("live").await, false, "live session");
    f.proof = Arc::default();
    assert_offered(&f.read("away").await, false, "away");
}

#[tokio::test]
async fn device_access_does_not_guess_when_the_proof_cannot_be_read() {
    let mut f = Fixture::away();
    f.db()
        .execute_batch(
            "PRAGMA ignore_check_constraints = 1;
             UPDATE roster SET attest_public_key = x'04', build_class = 'production';",
        )
        .unwrap();
    let reply = f.call("damaged", READ, json!({})).await;
    assert_eq!(reply["error"]["code"], "fed_target_unavailable", "{reply}");
}

#[tokio::test]
async fn device_access_watch_reports_a_recorded_and_a_withdrawn_proof() {
    let f = Fixture::away();
    let request = f.request(WATCH, json!({}));
    let runtime = Arc::clone(&f.inventory.runtime);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
    let ended = CancellationToken::new();
    let cancel = ended.clone();
    let session = tokio::spawn(async move {
        let emit = move |body| {
            let tx = tx.clone();
            async move { tx.send(body).await.is_ok() }
        };
        watch(
            Some(&runtime),
            Some(&Principal::Direct),
            &request,
            emit,
            cancel.cancelled(),
        )
        .await
    });
    let mut next = async |offered, when: &str| {
        let body = timeout(Duration::from_secs(30), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("no body after: {when}"))
            .unwrap();
        assert_offered(&serde_json::from_slice(&body).unwrap(), offered, when);
    };
    next(false, "paired without a proof").await;
    f.record_app_attest();
    next(true, "an iPhone's proof was recorded").await;
    let path = f.inventory.store_root.as_ref().unwrap().join("store.db");
    Fixture::pair(&path, f.key);
    next(false, "paired again").await;
    f.record_android();
    next(true, "an Android proof was recorded").await;
    f.withdraw_android();
    next(false, "the proof was withdrawn").await;
    ended.cancel();
    assert!(matches!(session.await.unwrap(), HandlerOutcome::Streamed));
}

/// Folder-browse vectors (v1.3 access, v1.4 session): the prefrontal folders-only
/// read switch for a paired desktop app device. The declaration lives in the
/// live catalog through the scripted daemon catalog, with no production
/// change: module `prefrontal`, management operation `folder.browse` as a
/// query, title "Browse folders", group `folder_browse` titled
/// "Browse folders on this computer", audience app only.
fn prefrontal_catalog_entry() -> (CatalogEntry, CatalogEntry) {
    let roles = vec![ProviderRole::ManagementSurface {
        operations: vec![ManagementOperation {
            name: "folder.browse".into(),
            kind: ManagementOperationKind::Query,
            description: Some("Browse folders".into()),
        }],
        config_schema: json!({"type":"object"}),
        concurrency: Concurrency::Serial,
        identity_scope: vec![],
        observability: vec![],
    }];
    let mut plain = CatalogEntry::new("prefrontal", roles, vec![]);
    plain.display_name = Some("Prefrontal".into());
    plain.incarnation = Some("fixture-daemon".into());
    plain.spawn = Some(7);
    plain.effective_declarations_digest = Some("b".repeat(64));
    plain.operation_titles = BTreeMap::from([("folder.browse".into(), "Browse folders".into())]);
    plain.operation_groups = BTreeMap::from([(
        "folder_browse".into(),
        OperationGroup::new(
            "Browse folders on this computer",
            None,
            vec!["folder.browse".into()],
        ),
    )]);
    let mut filtered = plain.clone();
    let declaration = json!({"version":1,"phone_operations":[
        {"surface":"management","name":"folder.browse","audience":["app"]}
    ]});
    filtered.effective_declarations = Some(BTreeMap::from([(
        "callosum".into(),
        declaration.as_object().unwrap().clone(),
    )]));
    (plain, filtered)
}

struct FolderBrowseFixture {
    inventory: InventoryFixture,
    key: PublicKey,
    cases: Vec<Value>,
}

impl FolderBrowseFixture {
    fn new(tag: &str, byte: &str, name: &str, class: &str) -> Self {
        use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
        let key = PublicKey::from_hex(&byte.repeat(32)).unwrap();
        let store_root = std::env::temp_dir().join(format!("{tag}-store-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&store_root).unwrap();
        let store = std::sync::Arc::new(
            crate::store::FedStore::open(&StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: store_root.join("store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let local_keypair =
            std::sync::Arc::new(fed_core::identity::DeviceKeypair::generate().unwrap());
        let mut inventory = InventoryFixture::with_named_peer(tag, key, name, store, local_keypair);
        inventory.store_root = Some(store_root.clone());
        let path = store_root.join("store.db");
        crate::store::rdv_cli_begin_pairing_ceremony_for_machine(
            &path,
            key,
            unix_now_ms() + 30_000,
            None,
        )
        .unwrap();
        assert_eq!(
            crate::store::rdv_cli_confirm_pairing_ceremony_for_device(&path, key, None, class)
                .unwrap(),
            crate::store::RdvPairingConfirmationOutcome::Granted
        );
        let entry = inventory.shared.store.roster_entry(key).unwrap().unwrap();
        inventory.runtime.publish_roster_entry_startup(key, entry);
        Self {
            inventory,
            key,
            cases: Vec::new(),
        }
    }

    fn request(&self, method: &str, mut params: Value) -> Value {
        params["fingerprint"] = json!(self.key.fingerprint());
        json!({"method": method, "params": params})
    }

    async fn call(&mut self, label: &str, method: &str, params: Value) -> Value {
        let request = self.request(method, params);
        let output = handle_with(
            Some(&self.inventory.runtime),
            Some(&Principal::Direct),
            &request,
            true,
            |_| async { Ok(()) },
        )
        .await;
        let reply = match output {
            HandlerOutcome::Response(body) => {
                json!({"body": serde_json::from_slice::<Value>(&body).unwrap()})
            }
            HandlerOutcome::Error { code, message } => {
                json!({"error":{"code":code,"message":message}})
            }
            other => panic!("unexpected outcome: {other:?}"),
        };
        let mut published = reply.clone();
        if method == PREVIEW {
            if let Some(body) = published.get_mut("body").and_then(Value::as_object_mut) {
                body.remove("asks");
            }
        }
        self.cases
            .push(json!({"case":label,"request":request,"reply":published}));
        reply
    }

    async fn read(&mut self, label: &str) -> Value {
        self.call(label, READ, json!({})).await["body"].clone()
    }

    fn revision(&self) -> u64 {
        self.inventory
            .shared
            .store
            .device_access_choices(self.key)
            .unwrap()
            .unwrap()
            .revision
    }

    async fn save(&mut self, label: &str, changes: Vec<Value>) -> Value {
        self.call(
            label,
            SAVE,
            json!({"revision":self.revision(),"request_id":label,"changes":changes}),
        )
        .await["body"]
            .clone()
    }
}

/// Find an operation row anywhere in a device-access reply, across all
/// modules and groups. The shared `row` helper only looks in the `remote`
/// module, which the folder-browse samples do not use.
fn any_row<'a>(access: &'a Value, name: &str) -> &'a Value {
    access["modules"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|module| {
            module["operations"].as_array().unwrap().iter().chain(
                module["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .flat_map(|group| group["operations"].as_array().unwrap()),
            )
        })
        .find(|operation| operation["name"] == name)
        .unwrap_or_else(|| panic!("missing {name}: {access}"))
}

/// Byte-compare the v1.3 access samples: desktop read on, save off plus
/// read off, and a phone read with no folder browse. The session catalogs
/// and the refused call live in `device-access-v1.5/session.json`, generated
/// from a live peer session in the own-declared operations tests.
#[tokio::test]
async fn device_access_folder_browse_vectors() {
    let mut desktop = FolderBrowseFixture::new("device-access-v12-desktop", "44", "desktop", "app");
    let mut phone = Fixture::new();
    phone.proof.store(true, Ordering::Release);
    let (plain, filtered) = prefrontal_catalog_entry();
    let (catalog, server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![plain], Duration::ZERO),
        (Some("prefrontal"), 1, vec![filtered], Duration::ZERO),
    ])
    .await;
    let local = catalog.list().await.unwrap();
    desktop
        .inventory
        .shared
        .sharing
        .install_access_catalog(&local);
    phone
        .inventory
        .shared
        .sharing
        .install_access_catalog(&local);
    let on = desktop.read("desktop_read_on").await;
    assert_eq!(on["class"], "app");
    assert_eq!(on["name"], "desktop");
    assert_eq!(on["customized"], false);
    assert_eq!(on["revision"], 1);
    let prefrontal = module_row(&on, "prefrontal");
    assert_eq!(prefrontal["display_name"], "Prefrontal");
    assert_eq!(prefrontal["state"], "on");
    assert_eq!(prefrontal["operations"], json!([]));
    let groups = prefrontal["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["id"], "folder_browse");
    assert_eq!(groups[0]["title"], "Browse folders on this computer");
    assert_eq!(groups[0]["state"], "on");
    let members = groups[0]["operations"].as_array().unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0]["name"], "folder.browse");
    assert_eq!(members[0]["surface"], "management");
    assert_eq!(members[0]["kind"], "read");
    assert_eq!(members[0]["title"], "Browse folders");
    assert_eq!(members[0]["source"], "declared");
    assert_eq!(members[0]["state"], "on");
    assert_eq!(members[0]["requires"], json!([]));
    let off = desktop
        .save(
            "folder_off",
            vec![json!({"module":"prefrontal","surface":"management","name":"folder.browse","enabled":false})],
        )
        .await;
    assert_eq!(off["refused"], json!([]));
    assert_eq!(any_row(&off["access"], "folder.browse")["state"], "off");
    assert_eq!(desktop.revision(), 2);
    let closed = desktop.read("desktop_read_off").await;
    assert_eq!(closed["customized"], true);
    assert_eq!(closed["revision"], 2);
    assert_eq!(any_row(&closed, "folder.browse")["state"], "off");
    let phone_read = phone.read("phone_read_without_folder_browse").await;
    assert_eq!(phone_read["class"], "phone");
    let mut names = Vec::new();
    for module in phone_read["modules"].as_array().unwrap() {
        for operation in module["operations"].as_array().unwrap() {
            names.push(operation["name"].as_str().unwrap().to_owned());
        }
        for group in module["groups"].as_array().unwrap() {
            for operation in group["operations"].as_array().unwrap() {
                names.push(operation["name"].as_str().unwrap().to_owned());
            }
        }
    }
    assert!(
        !names.contains(&"folder.browse".to_owned()),
        "phones must not be offered folder.browse: {phone_read}"
    );
    let mut cases = std::mem::take(&mut desktop.cases);
    cases.extend(std::mem::take(&mut phone.cases));
    vector_file("1.3", "access", cases);
    server.await.unwrap();
}
