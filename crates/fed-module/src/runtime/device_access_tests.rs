use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::subc::{ModulePhoneDeclaration, PhoneOperation};
use model::{GroupFacts, Requirement};
use tokio::time::timeout;

struct Fixture {
    inventory: InventoryFixture,
    key: PublicKey,
    proof: Arc<AtomicBool>,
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
        let proof = Arc::new(AtomicBool::new(false));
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
            generation: 1,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            modules: vec![LocalModule {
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
                    schema: json!({"type":"object"}),
                })
                .collect(),
                management_concurrency: WireConcurrency::Serial,
                operation_delivery: Default::default(),
                operation_payload: Default::default(),
                confirm_operations: Vec::new(),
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
                operations: ["publish", "future", "unavailable"]
                    .into_iter()
                    .map(|name| {
                        (
                            (PhoneOperationSurface::Tool, name.into()),
                            PhoneOperation {
                                audiences: BTreeSet::from([PhoneAudience::Phone]),
                                ..PhoneOperation::default()
                            },
                        )
                    })
                    .collect(),
            },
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
        let output = handle_value(
            Some(&self.inventory.runtime),
            Some(&Principal::Direct),
            &request,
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
        self.cases
            .push(json!({"case":label,"request":request,"reply":reply}));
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

fn operation_ref(name: &str) -> Value {
    json!({"module":"remote","surface":"tool","name":name})
}

fn row<'a>(access: &'a Value, name: &str) -> &'a Value {
    let remote = &access["modules"][0];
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

fn vector_file(name: &str, cases: Vec<Value>) {
    let path = format!("../../test-vectors/device-access-v1/{name}.json");
    let body = serde_json::to_string_pretty(&json!({"cases":cases})).unwrap() + "\n";
    if std::env::var_os("WRITE_DEVICE_ACCESS_VECTORS").is_some() {
        std::fs::write(path, body).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), body);
    }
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
        json!({"also_on":[],"also_off":[],"refused":refused})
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
    vector_file("operations", f.cases);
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
    vector_file("watch", cases);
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
