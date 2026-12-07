use crate::{runtime::RendezvousRuntime, DEVICES_READ_OPERATION};
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc};
use subc_client_rs::HandlerOutcome;
use subc_protocol::Principal;

/// Copy the published snapshot before building the reply, releasing the watch
/// borrow so inventory work cannot hold up the address publisher.
pub fn lan_addrs_from_candidates(
    updates: &tokio::sync::watch::Receiver<crate::rdv_control::CandidateSet>,
) -> Vec<String> {
    let snapshot = updates.borrow().clone();
    snapshot.devices_read_lan_addrs()
}

/// Serve the local operator inventory using the daemon-stamped caller.
pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    listen_addr: Option<SocketAddr>,
    lan_addrs: Option<Vec<String>>,
) -> HandlerOutcome {
    if value["method"] != DEVICES_READ_OPERATION
        || !value["params"]
            .as_object()
            .is_some_and(|params| params.is_empty())
    {
        return HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: "callosum.devices_read requires empty object params".into(),
        };
    }
    // Only the daemon-stamped route identity is authority; request JSON cannot
    // turn a module into the operator's direct client.
    if !matches!(caller, Some(Principal::Direct)) {
        return HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: "callosum.devices_read requires a direct caller".into(),
        };
    }
    match read_reply(runtime, listen_addr, lan_addrs).await {
        Ok(reply) => HandlerOutcome::Response(serde_json::to_vec(&reply).unwrap()),
        Err(refusal) => refusal,
    }
}

/// The complete inventory reply for a caller that has already been
/// authorized, or the typed refusal to send instead. `callosum.devices_watch`
/// reads its snapshots through this too, so each of its notices is exactly a
/// `callosum.devices_read` reply.
pub async fn read_reply(
    runtime: Option<&Arc<RendezvousRuntime>>,
    listen_addr: Option<SocketAddr>,
    lan_addrs: Option<Vec<String>>,
) -> Result<Value, HandlerOutcome> {
    let (Some(runtime), Some(lan_addrs)) = (runtime.cloned(), lan_addrs) else {
        return Err(HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "device inventory is not ready yet".into(),
        });
    };
    // A panicking lookup becomes the same typed refusal as a store error,
    // rather than taking the management handler down with it.
    let lookup =
        crate::blocking::run_blocking("devices read", move || runtime.devices_read()).await;
    match inventory_or_log(lookup) {
        Some(mut reply) => {
            reply["self"]["listen_addr"] =
                serde_json::json!(listen_addr.map(|addr| addr.to_string()));
            reply["self"]["lan_addrs"] = serde_json::json!(lan_addrs);
            Ok(reply)
        }
        None => Err(HandlerOutcome::Error {
            code: "fed_target_unavailable".into(),
            message: "could not read device inventory".into(),
        }),
    }
}

/// The inventory, or `None` after logging why it could not be read. The
/// caller gets one generic refusal for both failures, so the log is the only
/// place an operator can tell a store error from a panicked lookup.
fn inventory_or_log(
    lookup: Result<Result<Value, cortexkit_store::StoreError>, crate::blocking::BlockingTaskFailed>,
) -> Option<Value> {
    match lookup {
        Ok(Ok(reply)) => Some(reply),
        Ok(Err(error)) => {
            tracing::warn!(target: "callosum", "callosum.devices_read store lookup failed: {error}");
            None
        }
        Err(error) => {
            tracing::warn!(target: "callosum", "callosum.devices_read lookup task failed: {error}");
            None
        }
    }
}

#[cfg(test)]
#[path = "devices_read_lookup_log_tests.rs"]
mod lookup_log_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn code(outcome: HandlerOutcome) -> String {
        match outcome {
            HandlerOutcome::Error { code, .. } => code,
            other => panic!("expected typed refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn devices_read_requires_direct_route_principal_and_empty_params() {
        let request =
            json!({"method": DEVICES_READ_OPERATION, "params": {}, "principal": "direct"});
        for principal in [
            None,
            Some(Principal::Unverified),
            Some(Principal::Reserved {
                module_id: "prefrontal".into(),
            }),
            Some(Principal::Reserved {
                module_id: "ck".into(),
            }),
        ] {
            assert_eq!(
                code(handle_value(None, principal.as_ref(), &request, None, Some(vec![])).await),
                "fed_not_authorized"
            );
        }
        assert_eq!(
            code(handle_value(None, Some(&Principal::Direct), &request, None, Some(vec![])).await),
            "fed_not_ready"
        );
        for params in [json!(null), json!([]), json!(""), json!({"extra": true})] {
            let request = json!({"method": DEVICES_READ_OPERATION, "params": params});
            assert_eq!(
                code(
                    handle_value(None, Some(&Principal::Direct), &request, None, Some(vec![]))
                        .await
                ),
                "fed_bad_request"
            );
        }
        assert_eq!(
            code(
                handle_value(
                    None,
                    Some(&Principal::Direct),
                    &json!({"method": DEVICES_READ_OPERATION}),
                    None,
                    Some(vec![])
                )
                .await
            ),
            "fed_bad_request"
        );
    }
    use crate::runtime::RendezvousHealth;

    fn response_value(outcome: HandlerOutcome) -> Value {
        match outcome {
            HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
            other => panic!("expected reply, got {other:?}"),
        }
    }
    #[tokio::test]
    async fn devices_read_direct_caller_gets_full_shape_from_runtime_sources() {
        use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
        use fed_core::identity::DeviceKeypair;
        let peer = DeviceKeypair::generate().unwrap().public();
        let fixture = super::fixture::InventoryFixture::new("devices-read", peer);
        let (runtime, health) = (&fixture.runtime, Arc::clone(&fixture.shared.health));
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = Some(DeviceClass::Phone);
        runtime.publish_roster_entry_startup(peer, entry);
        health.set_for_peer(peer, "phone", "dialing");
        health.set_rendezvous(RendezvousHealth::Connected);
        let source = health.snapshot();
        let reply = response_value(
            handle_value(
                Some(runtime),
                Some(&subc_protocol::Principal::Direct),
                &serde_json::json!({"method": DEVICES_READ_OPERATION, "params": {}}),
                Some("127.0.0.1:7841".parse().unwrap()),
                Some(vec!["192.168.1.2:7841".into()]),
            )
            .await,
        );
        assert_eq!(
            reply,
            serde_json::json!({
                "hub": null,
                "devices": [{"name":"phone", "fingerprint":peer.fingerprint(), "device_class":"phone", "trust":"verified",
                    "tunnel":"dialing", "since_unix_ms":source["peers"]["phone"]["since_unix_ms"], "last_seen_unix_ms":null, "away_since_ms":null, "subscriptions_live":0, "release_build":false, "shares":[]}],
                "self": {"listen_addr":"127.0.0.1:7841", "lan_addrs":["192.168.1.2:7841"], "rendezvous":"connected",
                    "fingerprint":fixture.shared.keypair.public().fingerprint(), "account_name":null,
                    "wan_reachability":source["wan_reachability"], "wan_port_mapping":source["wan_port_mapping"], "watch_ops_offered":1,
                    "expose_profiles":[
                        {"name":"mobile","operation_count":2,"peers_using":1},
                        {"name":"zeta","operation_count":0,"peers_using":0}
                    ]}
            })
        );
        assert!(reply["devices"][0]["since_unix_ms"].as_u64().unwrap() > 0);
    }

    #[test]
    fn self_names_this_computer_from_its_listener_key_and_signed_device_list() {
        use crate::runtime::qr_pairing_tests::Fixture;
        let f = Fixture::new();
        let fixture = super::fixture::InventoryFixture::with_store(
            "devices-read-self",
            f.phone,
            Arc::clone(&f.store),
            Arc::clone(&f.local),
        );
        let own = f.local.public();
        let read = || fixture.runtime.devices_read().unwrap()["self"].clone();
        assert_eq!(read()["fingerprint"], own.fingerprint());

        // The signed list names only the phone, so this computer has no name.
        assert_eq!(read()["account_name"], Value::Null);

        let binding = f.store.qr_account_binding().unwrap().unwrap();
        f.store
            .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
                &[(own, &[][..], None, None, false)],
                2,
                &[],
                &[(own, "This\u{200b} Mac")],
                Some(&binding),
                &[],
                Some(own),
                None,
            )
            .unwrap();
        assert_eq!(
            read()["account_name"],
            "This Mac",
            "the registry name passes through display_safe"
        );

        // Without a selected credential the list is not this account's.
        f.store
            .qr_select_credential(None, crate::qr_pairing::now_ms())
            .unwrap();
        assert_eq!(read()["account_name"], Value::Null);
    }
}

/// A rendezvous runtime for the inventory tests and `callosum.devices_watch`.
/// The profile names `peer` as "phone" using
/// the "mobile" expose profile (two operations) beside an empty "zeta"
/// profile; the local catalog offers exactly one watch operation. Nothing is
/// on the roster and no health is recorded yet.
#[cfg(test)]
pub(crate) mod fixture {
    use crate::{
        roster::{LocalMembershipAuthority, RosterAuthority},
        runtime::{
            build_runtimes_with_control, new_catalog_credit_pool, new_catalog_parse_permits,
            new_catalog_watch, new_startup_buffer_budget, AuthorityDomains, HealthState,
            RendezvousRuntime, Shared,
        },
        store::FedStore,
        subc::{CatalogClient, ConsumerDispatchShared},
    };
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        catalog::{LocalModule, ManagementOp, ManagementSurface, WireConcurrency, WireOpKind},
        identity::{DeviceKeypair, PublicKey},
        profile::Profile,
    };
    use std::sync::Arc;

    pub(crate) struct InventoryFixture {
        /// Holds only the catalog's (missing) connection file.
        pub(crate) root: std::path::PathBuf,
        /// The store's directory, when the fixture opened the store itself.
        pub(crate) store_root: Option<std::path::PathBuf>,
        pub(crate) shared: Arc<Shared>,
        pub(crate) runtime: Arc<RendezvousRuntime>,
        pub(crate) settings: crate::settings::ActiveSettings,
    }

    impl InventoryFixture {
        pub(crate) fn new(tag: &str, peer: PublicKey) -> Self {
            let root = std::env::temp_dir().join(format!("{tag}-store-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let store = Arc::new(
                FedStore::open(&StorageDescriptor {
                    module_id: "callosum".into(),
                    storage_namespace: "default".into(),
                    isolation: Isolation::Module,
                    backend: StorageBackend::Sqlite {
                        path: root.join("store.db").to_string_lossy().into_owned(),
                    },
                })
                .unwrap(),
            );
            let mut fixture = Self::with_store(
                tag,
                peer,
                store,
                Arc::new(DeviceKeypair::generate().unwrap()),
            );
            fixture.store_root = Some(root);
            fixture
        }

        /// The same runtime over a store and identity the caller owns, for
        /// tests that need a fixed key or a signed account device list.
        pub(crate) fn with_store(
            tag: &str,
            peer: PublicKey,
            store: Arc<FedStore>,
            keypair: Arc<DeviceKeypair>,
        ) -> Self {
            Self::with_named_peer(tag, peer, "phone", store, keypair)
        }

        pub(crate) fn with_named_peer(
            tag: &str,
            peer: PublicKey,
            name: &str,
            store: Arc<FedStore>,
            keypair: Arc<DeviceKeypair>,
        ) -> Self {
            let root = std::env::temp_dir().join(format!("{tag}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let profile_raw = serde_json::json!({
                "device_key_path": "/tmp/key",
                "expose_profiles": {
                    "zeta": {"expose": []},
                    "mobile": {"expose": [
                        {"module": "remote", "tool": "read"},
                        {"module": "remote", "tool": "write"}
                    ]}
                },
                "peers": [{
                    "name": name,
                    "public_key_hex": peer.to_hex(),
                    "expose_profile": "mobile",
                    "bind_identity": {"project_root": ".", "session": "test"}
                }]
            })
            .to_string();
            let profile = Profile::parse(&profile_raw, keypair.public()).unwrap();
            let catalog_tx = new_catalog_watch();
            catalog_tx.send_replace(Some(Ok(Arc::new(crate::subc::LocalCatalog {
                outbound_projection_revision: None,
                sharing: Default::default(),
                phone_declarations: Default::default(),
                operation_metadata: Default::default(),
                generation: 1,
                modules: vec![LocalModule {
                    module_id: "inventory".into(),
                    module_version: "1".into(),
                    concurrency: None,
                    tools: vec![],
                    management: Some(ManagementSurface {
                        operations: vec![
                            ManagementOp {
                                payload_max_bytes: None,
                                name: "watch".into(),
                                kind: WireOpKind::Query,
                            },
                            ManagementOp {
                                payload_max_bytes: None,
                                name: "mutate".into(),
                                kind: WireOpKind::Mutate,
                            },
                            ManagementOp {
                                payload_max_bytes: None,
                                name: "unary".into(),
                                kind: WireOpKind::Query,
                            },
                        ],
                        config_schema: serde_json::json!({}),
                    }),
                    management_concurrency: WireConcurrency::Serial,
                    operation_payload: Default::default(),
                    operation_delivery: [
                        ("watch".into(), "watch".into()),
                        ("mutate".into(), "watch".into()),
                        ("ghost".into(), "watch".into()),
                    ]
                    .into(),
                }],
            }))));
            let settings = crate::settings::ActiveSettings::new(Default::default());
            let shared = Arc::new(Shared {
                settings: Some(settings.subscribe()),
                remote_pairing: Default::default(),
                secrets: Default::default(),
                keypair,
                profile,
                roster: RosterAuthority::new(),
                local_membership: LocalMembershipAuthority::new(),
                authority_domains: AuthorityDomains::reconstruct(&store),
                store: Arc::clone(&store),
                catalog: CatalogClient::new(&root.join("missing.json")),
                catalog_tx,
                active_peers: Default::default(),
                sharing: Default::default(),
                catalog_hub_wake: Default::default(),
                dispatch: ConsumerDispatchShared::disconnected(),
                relay_control: None,
                connection_file: root.join("missing.json"),
                own_module_id: "callosum".into(),
                health: Arc::new(HealthState::default()),
                probe_watch: Default::default(),
                shutdown: Default::default(),
                catalog_credit_pool: new_catalog_credit_pool(),
                catalog_parse_permits: new_catalog_parse_permits(),
                startup_buffer_budget: new_startup_buffer_budget(),
                leaf_bridges: Default::default(),
            });
            let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
            Self {
                root,
                store_root: None,
                shared,
                runtime,
                settings,
            }
        }

        pub(crate) fn apply_settings(&self, effective: serde_json::Value) {
            use subc_client_rs::config::{ConfigStatus, ConfigView};
            self.settings
                .apply(
                    "callosum",
                    ConfigView::new(
                        1,
                        effective,
                        Default::default(),
                        vec![],
                        ConfigStatus::Active,
                    ),
                )
                .unwrap();
        }
    }

    impl Drop for InventoryFixture {
        fn drop(&mut self) {
            self.shared.shutdown.cancel();
            let _ = std::fs::remove_dir_all(&self.root);
            if let Some(store_root) = &self.store_root {
                let _ = std::fs::remove_dir_all(store_root);
            }
        }
    }
}
