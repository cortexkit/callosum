//! Test-only module-secret server. Each daemon rig owns its snapshot and process.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use subc_client_rs::{serve_with_handle, HandlerOutcome, ModuleHandler, RequestCtx};
use subc_protocol::manifest::{
    Concurrency, ManagementOperation, ManagementOperationKind, ModuleManifest, ProviderRole,
};

#[derive(Clone, Serialize, Deserialize)]
struct Item {
    value: String,
    version: u64,
    protected: bool,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Secrets {
    items: BTreeMap<String, Item>,
}
struct Store {
    path: PathBuf,
    secrets: Secrets,
}

fn error(code: &str, class: &str) -> Value {
    json!({"error":{"code":code,"class":class}})
}
fn absent() -> Value {
    error("not_found", "credential_absent")
}
fn conflict() -> Value {
    error("module_secret_version_conflict", "permanent")
}
fn protected() -> Value {
    error("module_secret_protected", "permanent")
}
fn invalid() -> Value {
    error("bad_request", "permanent")
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && (name.as_bytes()[0].is_ascii_lowercase() || name.as_bytes()[0].is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

impl Store {
    fn open(path: PathBuf) -> Result<Self, String> {
        let secrets = match std::fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|_| "invalid test vault snapshot")?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Secrets::default(),
            Err(_) => return Err("read test vault snapshot".into()),
        };
        Ok(Self { path, secrets })
    }
    fn persist(&self, secrets: &Secrets) -> Result<(), String> {
        let bytes = serde_json::to_vec(secrets).map_err(|_| "encode test vault snapshot")?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| "create test vault directory")?;
        }
        let mut file = fed_core::atomic_file::AtomicFile::new(
            &self.path,
            fed_core::atomic_file::FileMode::OwnerOnly,
        )
        .map_err(|_| "stage test vault snapshot")?;
        file.write_all(&bytes)
            .map_err(|_| "write test vault snapshot")?;
        file.publish(false)
            .map_err(|_| "publish test vault snapshot".into())
    }
    fn request(&mut self, body: &[u8]) -> Value {
        let request: Value = match serde_json::from_slice(body) {
            Ok(request) => request,
            Err(_) => return json!({"result":invalid()}),
        };
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            return json!({"result":invalid()});
        };
        let Some(params) = request.get("params").and_then(Value::as_object) else {
            return json!({"result":invalid()});
        };
        if method == "module_secret.list" {
            let items: Vec<_> = self.secrets.items.iter().map(|(name, item)| json!({"name":name,"version":item.version,"protected":item.protected,"state":"active","updated_at_ms":0})).collect();
            return json!({"result":{"items":items}});
        }
        let Some(name) = params
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| valid_name(name))
        else {
            return json!({"result":invalid()});
        };
        let current = self.secrets.items.get(name);
        let expected = match params.get("expected_version") {
            None => None,
            Some(value) => match value.as_u64() {
                Some(version) => Some(version),
                None => return json!({"result":invalid()}),
            },
        };
        let result = match method {
            "module_secret.get" => current.map_or_else(absent, |item| json!({"name":name,"value":item.value,"version":item.version,"protected":item.protected})),
            "module_secret.put" | "module_secret.delete" => {
                if expected.is_some_and(|version| current.map(|item| item.version) != Some(version)) { conflict() }
                else if current.is_some_and(|item| item.protected) { protected() }
                else { self.mutate(method, name, params) }
            }
            _ => error("unknown_method", "permanent"),
        };
        json!({"result":result})
    }
    fn mutate(
        &mut self,
        method: &str,
        name: &str,
        params: &serde_json::Map<String, Value>,
    ) -> Value {
        let mut candidate = self.secrets.clone();
        let result = if method == "module_secret.delete" {
            if candidate.items.remove(name).is_none() {
                return absent();
            }
            json!({"deleted":true})
        } else {
            let old = candidate.items.get(name);
            if old.is_some() && params.contains_key("protected") {
                return protected();
            }
            let protection = match params.get("protected") {
                None => false,
                Some(value) => match value.as_bool() {
                    Some(value) => value,
                    None => return invalid(),
                },
            };
            let Some(encoded) = params.get("value").and_then(Value::as_str) else {
                return invalid();
            };
            let Ok(bytes) = STANDARD.decode(encoded) else {
                return invalid();
            };
            if bytes.len() > 65_536 || (old.is_none() && candidate.items.len() >= 64) {
                return error("module_secret_limit", "permanent");
            }
            let Some(version) = old.map_or(Some(1), |item| item.version.checked_add(1)) else {
                return error("module_secret_limit", "permanent");
            };
            let created = old.is_none();
            candidate.items.insert(
                name.into(),
                Item {
                    value: STANDARD.encode(bytes),
                    version,
                    protected: protection,
                },
            );
            json!({"name":name,"version":version,"created":created})
        };
        // Commit before replying: restarting the whole daemon must retain the
        // imported identity even though its legacy import file has been deleted.
        if self.persist(&candidate).is_err() {
            return error("storage_unavailable", "transient");
        }
        self.secrets = candidate;
        result
    }
}

struct Handler(Arc<Mutex<Store>>);
#[async_trait::async_trait]
impl ModuleHandler for Handler {
    async fn handle(&self, _ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let store = self.0.clone();
        let result = tokio::task::spawn_blocking(move || {
            store
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .request(&body)
        })
        .await;
        let reply =
            result.unwrap_or_else(|_| json!({"result":error("storage_unavailable", "transient")}));
        HandlerOutcome::Response(serde_json::to_vec(&reply).expect("JSON reply"))
    }
}
fn manifest() -> ModuleManifest {
    ModuleManifest::builder("claustrum", "0.0.0-test")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ManagementSurface {
            operations: [
                "module_secret.list",
                "module_secret.get",
                "module_secret.put",
                "module_secret.delete",
            ]
            .into_iter()
            .map(|name| ManagementOperation {
                name: name.into(),
                description: None,
                kind: if name.ends_with("list") || name.ends_with("get") {
                    ManagementOperationKind::Query
                } else {
                    ManagementOperationKind::Mutate
                },
            })
            .collect(),
            config_schema: json!({"type":"object"}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::Serial,
        }])
        .build()
}
#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().collect();
    let connection = args
        .windows(2)
        .find(|pair| pair[0] == "--subc")
        .map(|pair| Path::new(&pair[1]))
        .ok_or("missing --subc")?;
    let state = std::env::var_os("CALLOSUM_TEST_VAULT_STATE")
        .map(PathBuf::from)
        .ok_or("missing per-rig vault state path")?;
    let store = Store::open(state)?;
    let (_handle, serve) =
        serve_with_handle(connection, manifest(), Handler(Arc::new(Mutex::new(store))))
            .await
            .map_err(|_| "test vault registration failed")?;
    serve
        .await
        .map_err(|_| "test vault connection failed".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        root: PathBuf,
        store: Store,
    }
    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("callosum-test-vault-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            Self {
                store: Store::open(root.join("secrets.json")).unwrap(),
                root,
            }
        }
        fn call(&mut self, method: &str, params: Value) -> Value {
            self.store
                .request(&serde_json::to_vec(&json!({"method":method,"params":params})).unwrap())
                ["result"]
                .clone()
        }
        fn put(&mut self, name: &str, value: &[u8], expected: Option<u64>) -> Value {
            let mut params = json!({"name":name,"value":STANDARD.encode(value)});
            if let Some(version) = expected {
                params["expected_version"] = json!(version);
            }
            self.call("module_secret.put", params)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn claustrum_stub_crud_matches_client_reply_shapes_and_hides_values_in_list() {
        use cortexkit_claustrum_client::{ModuleSecretSummary, ModuleSecretWritten};
        let mut f = Fixture::new();
        assert_eq!(f.call("module_secret.list", json!({})), json!({"items":[]}));
        let absent = f.call("module_secret.get", json!({"name":"device-token"}));
        assert_eq!(
            absent,
            json!({"error":{"code":"not_found","class":"credential_absent"}})
        );
        let put: ModuleSecretWritten =
            serde_json::from_value(f.put("device-token", b"synthetic-bearer", None)).unwrap();
        assert_eq!(
            (put.name.as_str(), put.version, put.created),
            ("device-token", 1, true)
        );
        let got = f.call("module_secret.get", json!({"name":"device-token"}));
        assert_eq!(
            got,
            json!({"name":"device-token","version":1,"value":STANDARD.encode(b"synthetic-bearer"),"protected":false})
        );
        let list = f.call("module_secret.list", json!({}));
        let metadata: Vec<ModuleSecretSummary> =
            serde_json::from_value(list["items"].clone()).unwrap();
        assert_eq!(metadata.len(), 1);
        assert_eq!(metadata[0].version, 1);
        assert!(list["items"][0].get("value").is_none());
        assert_eq!(f.put("device-token", b"replacement", Some(1))["version"], 2);
        assert_eq!(
            f.call(
                "module_secret.delete",
                json!({"name":"device-token","expected_version":2})
            ),
            json!({"deleted":true})
        );
        assert_eq!(f.call("module_secret.list", json!({})), json!({"items":[]}));
    }

    #[test]
    fn claustrum_stub_stale_put_and_delete_do_not_change_the_item() {
        let mut f = Fixture::new();
        f.put("pending-enrollment", b"journal", None);
        let before = std::fs::read(&f.store.path).unwrap();
        assert_eq!(
            f.put("pending-enrollment", b"stale", Some(2))["error"]["code"],
            "module_secret_version_conflict"
        );
        assert_eq!(
            f.call(
                "module_secret.delete",
                json!({"name":"pending-enrollment","expected_version":2})
            )["error"]["code"],
            "module_secret_version_conflict"
        );
        assert_eq!(std::fs::read(&f.store.path).unwrap(), before);
        assert_eq!(
            f.call("module_secret.get", json!({"name":"pending-enrollment"}))["value"],
            STANDARD.encode(b"journal")
        );
    }

    #[test]
    fn claustrum_stub_protection_is_create_only_and_prevents_update_and_delete() {
        let mut f = Fixture::new();
        assert_eq!(f.call("module_secret.put", json!({"name":"identity","value":STANDARD.encode(b"synthetic-key"),"protected":true}))["created"], true);
        let before = std::fs::read(&f.store.path).unwrap();
        assert_eq!(
            f.put("identity", b"other", Some(1))["error"]["code"],
            "module_secret_protected"
        );
        assert_eq!(
            f.call(
                "module_secret.delete",
                json!({"name":"identity","expected_version":1})
            )["error"]["code"],
            "module_secret_protected"
        );
        assert_eq!(std::fs::read(&f.store.path).unwrap(), before);
        f.put("device-token", b"mutable", None);
        for protection in [true, false] {
            assert_eq!(f.call("module_secret.put", json!({"name":"device-token","value":STANDARD.encode(b"other"),"expected_version":1,"protected":protection}))["error"]["code"], "module_secret_protected");
        }
        assert_eq!(
            f.call("module_secret.get", json!({"name":"device-token"}))["version"],
            1
        );
    }

    #[test]
    fn claustrum_stub_snapshot_survives_daemon_replacement_and_is_per_rig() {
        let mut first = Fixture::new();
        let mut other = Fixture::new();
        first.put("identity", b"same-rig-identity", None);
        first.put("device-token", b"old", None);
        first.put("device-token", b"new", Some(1));
        let mut restarted = Store::open(first.store.path.clone()).unwrap();
        let get = |store: &mut Store, name: &str| {
            store.request(
                &serde_json::to_vec(&json!({"method":"module_secret.get","params":{"name":name}}))
                    .unwrap(),
            )
        };
        assert_eq!(
            get(&mut restarted, "identity")["result"]["value"],
            STANDARD.encode(b"same-rig-identity")
        );
        assert_eq!(get(&mut restarted, "device-token")["result"]["version"], 2);
        assert_eq!(
            other.call("module_secret.list", json!({})),
            json!({"items":[]})
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&first.store.path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn claustrum_stub_validates_names_values_and_module_limits() {
        let mut f = Fixture::new();
        for name in ["", ".bad", "Uppercase", "has space", &"a".repeat(65)] {
            assert_eq!(f.put(name, b"value", None)["error"]["code"], "bad_request");
        }
        assert_eq!(
            f.call(
                "module_secret.put",
                json!({"name":"bad-base64","value":"not base64!"})
            )["error"]["code"],
            "bad_request"
        );
        assert_eq!(
            f.put("oversize", &vec![0; 65_537], None)["error"]["code"],
            "module_secret_limit"
        );
        for index in 0..64 {
            assert_eq!(
                f.put(&format!("item-{index}"), b"fixture", None)["created"],
                true
            );
        }
        assert_eq!(
            f.put("one-too-many", b"fixture", None)["error"]["code"],
            "module_secret_limit"
        );
        assert_eq!(f.put("item-0", b"replacement", Some(1))["version"], 2);
    }
}
