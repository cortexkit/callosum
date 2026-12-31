
    #[cfg(test)]
    use super::*;
    #[cfg(test)]
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_machine,
        RdvPairingConfirmationOutcome,
    };
    #[cfg(test)]
    use fed_core::frame::VersionedKey;
    #[cfg(test)]
    use fed_core::session::HelloError;
    #[cfg(test)]
    use std::path::Path;
    #[cfg(test)]
    use subc_protocol::MachineId;
    #[cfg(test)]
    const ID_LOCAL: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
    #[cfg(test)]
    const ID_X: &str = "11111111111111111111111111111111";
    #[cfg(test)]
    const ID_Y: &str = "22222222222222222222222222222222";
    #[cfg(test)]
    const ID_Z: &str = "33333333333333333333333333333333";
    #[cfg(test)]
    const ID_W: &str = "44444444444444444444444444444444";
    #[cfg(test)]
    const REMOTE_INCARNATION: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";
    #[cfg(test)]
    struct FixedRecord(Option<KeyRecord>);
    #[cfg(test)]
    impl OwnKeyRecordSource for FixedRecord {
        fn current(&self) -> Option<KeyRecord> {
            self.0.clone()
        }
    }
    /// Two kinds, both at `version`.
    #[cfg(test)]
    fn record(version: u64, seal: &str) -> KeyRecord {
        KeyRecord::new([
            ("seal_x25519".to_string(), VersionedKey::new(seal, version)),
            (
                "msgsig_ed25519".to_string(),
                VersionedKey::new("5151", version),
            ),
        ])
        .unwrap()
    }
    #[cfg(test)]
    fn seen(versions: &[(&str, u64)]) -> KeyRecordSeen {
        KeyRecordSeen::new(
            versions
                .iter()
                .map(|(kind, version)| (kind.to_string(), *version)),
        )
        .unwrap()
    }
    #[cfg(test)]
    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "fed-n1-identity-{tag}-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }
    #[cfg(test)]
    fn store_path(root: &Path) -> PathBuf {
        root.join("store.db")
    }
    #[cfg(test)]
    fn open_store(root: &Path) -> Arc<FedStore> {
        Arc::new(
            FedStore::open(&cortexkit_store::StorageDescriptor {
                module_id: "callosum".to_string(),
                storage_namespace: "default".to_string(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: store_path(root).to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        )
    }
    /// Pair `peer` through the real ceremony, binding `bound` when given.
    #[cfg(test)]
    fn pair(root: &Path, peer: PublicKey, bound: Option<&str>) {
        let bound = bound.map(|id| MachineId::parse(id).unwrap());
        rdv_cli_begin_pairing_ceremony_for_machine(
            &store_path(root),
            peer,
            unix_now_ms() + 600_000,
            bound.as_ref(),
        )
        .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_machine(&store_path(root), peer, bound.as_ref())
                .unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    }
    /// One fed-module process: its store, its peer runtimes and the runtime
    /// that owns the one accessor.
    #[cfg(test)]
    struct Node {
        root: PathBuf,
        keypair: Arc<DeviceKeypair>,
        shared: Arc<Shared>,
        runtime: Arc<RendezvousRuntime>,
        peers: Vec<PeerRuntime>,
    }
    #[cfg(test)]
    impl Node {
        /// Build the process over `root`, whose store already holds its rows.
        fn start(root: &Path, keypair: Arc<DeviceKeypair>, peers: &[PublicKey]) -> Self {
            Self::start_with_settings(root, keypair, peers, None)
        }

        fn start_with_settings(
            root: &Path,
            keypair: Arc<DeviceKeypair>,
            peers: &[PublicKey],
            settings: Option<crate::settings::Settings>,
        ) -> Self {
            Self::start_with_services(
                root,
                keypair,
                peers,
                settings,
                CatalogClient::scripted(Vec::new()),
                ConsumerDispatchShared::disconnected(),
            )
        }

        fn start_with_services(
            root: &Path,
            keypair: Arc<DeviceKeypair>,
            peers: &[PublicKey],
            settings: Option<crate::settings::Settings>,
            catalog: CatalogClient,
            dispatch: Arc<ConsumerDispatchShared>,
        ) -> Self {
            let store = open_store(root);
            let peer_entries: Vec<String> = peers
                .iter()
                .enumerate()
                .map(|(index, key)| {
                    format!(
                        r#"{{
                          "name": "p{index}",
                          "public_key_hex": "{}",
                           "expose_profile": "test",
                          "bind_identity": {{ "project_root": ".", "session": "s" }}
                        }}"#,
                        key.to_hex()
                    )
                })
                .collect();
            let profile = Profile::parse(
                &format!(
                    r#"{{ "device_key_path": "/tmp/fed-n1-identity.key", "expose_profiles": {{"test": {{"expose": [{{ "module": "remote", "tool": "t" }}]}}}}, "peers": [{}] }}"#,
                    peer_entries.join(",")
                ),
                keypair.public(),
            )
            .unwrap();
            let shared = Arc::new(Shared {
                settings: settings.map(|settings| watch::channel(Some(settings)).1),
                remote_pairing: Default::default(),
                secrets: Default::default(),
                catalog,
                dispatch,
                connection_file: root.join("unused-connection.json"),
                own_module_id: "fed-n1-identity".to_string(),
                ..Shared::for_test(Arc::clone(&keypair), profile, store, root)
            });
            let (peers, _router, runtime) = build_runtimes_with_control(Arc::clone(&shared));
            Self {
                root: root.to_path_buf(),
                keypair,
                shared,
                runtime,
                peers,
            }
        }

        fn manager_for(&mut self, peer: PublicKey) -> ConnectionManager {
            let index = self
                .peers
                .iter()
                .position(|runtime| runtime.peer.public_key == peer)
                .expect("peer runtime");
            ConnectionManager::new(self.peers.remove(index))
        }

        fn admission(&self, peer: PublicKey) -> Arc<PeerAdmission> {
            Arc::clone(
                &self
                    .runtime
                    .peers
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&peer)
                    .expect("peer admission")
                    .admission,
            )
        }

        fn set_own_record(&self, own: Option<KeyRecord>) {
            self.shared
                .health
                .set_own_key_record_source(Arc::new(FixedRecord(own)));
        }

        fn set_class(&self, peer: PublicKey, class: DeviceClass) {
            let store = &self.shared.store;
            let entry = store.roster_entry(peer).unwrap().unwrap();
            let facts = store.learned_facts_read(peer).unwrap().unwrap();
            crate::store::roster_cli_set_class(
                &store_path(&self.root),
                peer,
                entry.roster_version,
                facts.bound_machine_id.as_deref(),
                class.as_str(),
            )
            .unwrap();
            self.admission(peer)
                .publish_roster_entry(store.roster_entry(peer).unwrap().unwrap());
        }

        /// Whether the `peer_facts` row exists, read from the table itself.
        fn has_facts_row(&self, peer: PublicKey) -> bool {
            rusqlite::Connection::open(store_path(&self.root))
                .unwrap()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM peer_facts WHERE peer_pubkey_hex = ?1)",
                    [peer.to_hex()],
                    |row| row.get(0),
                )
                .unwrap()
        }

        fn identity_health(&self) -> serde_json::Value {
            self.shared.health.snapshot()["identity"].clone()
        }

        fn stop(self) {
            self.shared.shutdown.cancel();
        }
    }
    /// A node whose store records `own_id` and pairs each peer with its bound
    /// id, if any.
    #[cfg(test)]
    fn node(tag: &str, own_id: Option<&str>, peers: &[(PublicKey, Option<&str>)]) -> Node {
        node_with_settings(tag, own_id, peers, None)
    }

    #[cfg(test)]
    fn node_with_settings(
        tag: &str,
        own_id: Option<&str>,
        peers: &[(PublicKey, Option<&str>)],
        settings: Option<crate::settings::Settings>,
    ) -> Node {
        let root = temp_root(tag);
        let store = open_store(&root);
        if let Some(own_id) = own_id {
            store
                .record_machine_id(&MachineId::parse(own_id).unwrap())
                .unwrap();
        }
        drop(store);
        for (peer, bound) in peers {
            pair(&root, *peer, *bound);
        }
        let keys: Vec<PublicKey> = peers.iter().map(|(peer, _)| *peer).collect();
        Node::start_with_settings(
            &root,
            Arc::new(DeviceKeypair::generate().unwrap()),
            &keys,
            settings,
        )
    }
    #[cfg(test)]
    fn platform_row(peer: PublicKey, platform: &str) -> RegistryRow {
        serde_json::from_value(serde_json::json!({
            "x25519_pubkey_hex": peer.to_hex(),
            "ed25519_pubkey_hex": "00".repeat(32),
            "name": "device", "platform": platform, "candidates": [],
            "last_seen_ms": "1", "online": false,
            "reenrolled_after_tombstone": false
        }))
        .unwrap()
    }
    #[cfg(test)]
    #[tokio::test]
    async fn registry_platform_apply_persists_offline_and_rejects_self_and_invalid() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let node = node("platform-persist", None, &[(peer, None)]);
        node.runtime
            .apply_registry_row(&platform_row(peer, "ios"), 1)
            .await
            .unwrap();
        assert_eq!(
            node.shared
                .store
                .rdv_registry_platform(peer)
                .unwrap()
                .as_deref(),
            Some("ios")
        );
        let self_key = node.keypair.public();
        node.runtime
            .apply_registry_row(&platform_row(self_key, "macos"), 2)
            .await
            .unwrap();
        assert_eq!(
            node.shared.store.rdv_registry_platform(self_key).unwrap(),
            None
        );
        for invalid in [
            "".to_string(),
            "x".repeat(65),
            "ios\n".to_string(),
            "téléphone".to_string(),
        ] {
            node.runtime
                .apply_registry_row(&platform_row(peer, &invalid), 3)
                .await
                .unwrap();
            assert_eq!(
                node.shared
                    .store
                    .rdv_registry_platform(peer)
                    .unwrap()
                    .as_deref(),
                Some("ios")
            );
        }
        assert!(
            node.runtime
                .apply_registry_snapshot(
                    &[
                        platform_row(peer, "android"),
                        platform_row(self_key, "macos")
                    ],
                    4
                )
                .await
        );
        assert_eq!(
            node.shared.store.rdv_registry_platform(self_key).unwrap(),
            None
        );
        let root = node.root.clone();
        node.stop();
        let reopened = open_store(&root);
        assert_eq!(
            reopened.rdv_registry_platform(peer).unwrap().as_deref(),
            Some("android")
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn registry_platform_only_peer_is_listed_but_unverified_and_tombstoned_are_not() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let node = node("platform-list", None, &[(peer, None)]);
        assert_eq!(node.runtime.peer_keys(peer), None);
        node.shared
            .store
            .rdv_upsert_registry_platform(peer, "ios")
            .unwrap();
        assert_eq!(
            node.runtime.peer_keys_read().unwrap(),
            vec![PeerKeys {
                public_key: peer,
                device_class: None,
                pairing_id: format!("{}:1", node.shared.store.incarnation()),
                machine_id: None,
                key_record: None,
                registry_platform: Some("ios".to_string()),
            }]
        );
        transition(&node, peer, RosterEntry::local(LocalTrust::Pending, 0));
        assert!(node.runtime.peer_keys_read().unwrap().is_empty());
        transition(&node, peer, RosterEntry::local(LocalTrust::Verified, 0));
        node.admission(peer).publish_tombstone();
        assert!(node.runtime.peer_keys_read().unwrap().is_empty());
        node.stop();
    }
    #[cfg(test)]
    fn remote_params() -> HelloParams {
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            keepalive_interval_ms: 15_000,
            incarnation: REMOTE_INCARNATION.to_string(),
            ledger_epoch: "remote-ledger-epoch".to_string(),
            device_name: "remote".to_string(),
            features: SUPPORTED_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }
    /// What the hand-driven remote sends as its hello.
    #[cfg(test)]
    enum RemoteHello {
        Announce(HelloAnnouncement),
        /// A raw header, sent as is: how an out-of-bounds value reaches us.
        Raw(Vec<u8>),
        /// Answer with an ordinary hello and preserve the original header bytes we read.
        Capture(tokio::sync::oneshot::Sender<Vec<u8>>),
    }
    /// Run one real `prepare_session` on `manager` against `remote`. Returns
    /// whether the local side prepared the session, and what the remote read
    /// from our hello (when it ran a hello exchange at all).
    #[cfg(test)]
    async fn session(
        manager: &ConnectionManager,
        local: &DeviceKeypair,
        remote: &DeviceKeypair,
        remote_hello: RemoteHello,
    ) -> (bool, Option<Result<NegotiatedSession, HelloError>>) {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let pinned = [local.public()];
        let hub_attempt = manager.runtime.shared.store.hub_hello_attempt(remote.public()).unwrap();
        let (local_noise, remote_noise) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(local.clone()), remote.public()),
            respond(&mut b, std::sync::Arc::new(remote.clone()), &pinned),
        );
        let raw = RawConnection {
            hub_attempt,
            stream: Box::new(a),
            noise: local_noise.unwrap(),
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        };
        let mut remote_noise = remote_noise.unwrap();
        let (decided_tx, decided_rx) = tokio::sync::oneshot::channel::<()>();
        let remote_side = async move {
            match remote_hello {
                RemoteHello::Announce(announce) => Some(
                    exchange_hello_announcing(
                        &mut b,
                        &mut remote_noise,
                        &remote_params(),
                        &announce,
                    )
                    .await,
                ),
                RemoteHello::Raw(header) => {
                    remote_noise
                        .send_all(&mut b, &encode_frame(&header, &[]).unwrap())
                        .await
                        .unwrap();
                    // Hold the pipe open until the local side has decided, so
                    // the decision is about the header and never about the
                    // pipe closing under it.
                    let _ = decided_rx.await;
                    None
                }
                RemoteHello::Capture(capture) => {
                    // This responder makes no second key exchange offer. The
                    // dialer can then send its ordinary hello under the current keys.
                    let header = fed_core::session::encode_hello(
                        &remote_params(),
                        &HelloAnnouncement::default(),
                    );
                    remote_noise
                        .send_all(&mut b, &encode_frame(&header, &[]).unwrap())
                        .await
                        .unwrap();
                    let mut frame = Vec::new();
                    remote_noise.recv_chunk(&mut b, &mut frame).await.unwrap();
                    let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
                    assert_eq!(&frame[4 + len..], &[0; 4], "hello has no body");
                    capture.send(frame[4..4 + len].to_vec()).unwrap();
                    let _ = decided_rx.await;
                    None
                }
            }
        };
        let local_side = async move {
            let prepared =
                tokio::time::timeout(Duration::from_secs(30), manager.prepare_session(raw))
                    .await
                    .expect("the local side never decided on the remote hello");
            let _ = decided_tx.send(());
            prepared
        };
        let (prepared, remote_view) = tokio::join!(local_side, remote_side);
        (prepared.is_some(), remote_view)
    }
    #[cfg(test)]
    fn announce(
        machine_id: Option<&str>,
        key_record: Option<KeyRecord>,
        seen: Option<KeyRecordSeen>,
    ) -> HelloAnnouncement {
        HelloAnnouncement {
            machine_id: machine_id.map(str::to_string),
            key_record,
            key_record_seen: seen,
            hub: None,
            hub_detached: false,
            lets_you_add: None,
        }
    }
    // -----------------------------------------------------------------------
    // Emission
    // -----------------------------------------------------------------------

    /// The hello carries `machine_id` exactly when `fed_identity.machine_id`
    /// is recorded, and omits it otherwise: never an empty or invented value.
    #[cfg(test)]
    #[tokio::test]
    async fn emitted_hello_carries_machine_id_exactly_when_recorded() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("emit-id", None, &[(remote.public(), None)]);
        let manager = node.manager_for(remote.public());
        let (prepared, seen) = session(
            &manager,
            &node.keypair,
            &remote,
            RemoteHello::Announce(HelloAnnouncement::default()),
        )
        .await;
        assert!(prepared);
        let seen = seen.unwrap().expect("the remote accepts our hello");
        assert_eq!(seen.peer_announcement.machine_id, None);
        assert_eq!(
            seen.peer_announcement.key_record, None,
            "no record is invented"
        );

        node.shared
            .store
            .record_machine_id(&MachineId::parse(ID_LOCAL).unwrap())
            .unwrap();
        let (prepared, seen) = session(
            &manager,
            &node.keypair,
            &remote,
            RemoteHello::Announce(HelloAnnouncement::default()),
        )
        .await;
        assert!(prepared);
        assert_eq!(
            seen.unwrap()
                .unwrap()
                .peer_announcement
                .machine_id
                .as_deref(),
            Some(ID_LOCAL)
        );
        node.stop();
    }
    /// Both key maps are useful only to computers. A class assigned after
    /// manager creation must be reflected in its outgoing hello.
    #[cfg(test)]
    #[tokio::test]
    async fn emitted_hello_key_maps_follow_the_current_roster_class() {
        let record = KeyRecord::new([
            (MSGSIG_KIND.to_string(), VersionedKey::new("0011", 1)),
            (
                VAULT_TRANSFER_KIND.to_string(),
                VersionedKey::new("2233", 2),
            ),
            (
                FLEET_EPOCH_WRAP_KIND.to_string(),
                VersionedKey::new("4455", 3),
            ),
            (FLEET_RECORD_KIND.to_string(), VersionedKey::new("6677", 4)),
        ])
        .unwrap();
        for class in [
            Some(DeviceClass::Phone),
            Some(DeviceClass::Sim),
            Some(DeviceClass::App),
            None,
            Some(DeviceClass::Computer),
        ] {
            let remote = DeviceKeypair::generate().unwrap();
            let tag = format!("emit-key-{}", class.map_or("unknown", DeviceClass::as_str));
            let mut node = node(&tag, Some(ID_LOCAL), &[(remote.public(), None)]);
            node.set_own_record(Some(record.clone()));
            node.shared
                .store
                .record_session_facts(
                    remote.public(),
                    1,
                    fed_store::store::HubHelloAttempt {
                        role_revision: 0,
                        pairing: Some(1),
                    },
                    &announce(None, Some(record.clone()), None),
                    unix_now_ms(),
                )
                .unwrap();
            let manager = node.manager_for(remote.public());
            if let Some(class) = class {
                node.set_class(remote.public(), class);
            }
            let (prepared, heard) = session(
                &manager,
                &node.keypair,
                &remote,
                RemoteHello::Announce(HelloAnnouncement::default()),
            )
            .await;
            assert!(prepared, "class {class:?}");
            let emitted = heard.unwrap().unwrap().peer_announcement;
            assert_eq!(emitted.machine_id.as_deref(), Some(ID_LOCAL));
            if class == Some(DeviceClass::Computer) {
                assert_eq!(emitted.key_record.as_ref().unwrap().keys().len(), 4);
                assert_eq!(emitted.key_record, Some(record.clone()));
                assert_eq!(
                    emitted.key_record_seen,
                    Some(seen(&[
                        (MSGSIG_KIND, 1),
                        (VAULT_TRANSFER_KIND, 2),
                        (FLEET_EPOCH_WRAP_KIND, 3),
                        (FLEET_RECORD_KIND, 4),
                    ]))
                );
            } else {
                assert_eq!(emitted.key_record, None, "class {class:?}");
                assert_eq!(emitted.key_record_seen, None, "class {class:?}");
            }
            node.stop();
        }
    }

    #[cfg(test)]
    #[tokio::test]
    async fn app_hello_cannot_publish_a_key_record() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("app-key-record", None, &[(remote.public(), None)]);
        node.set_class(remote.public(), DeviceClass::App);
        let manager = node.manager_for(remote.public());
        let key = KeyRecord::new([(MSGSIG_KIND.to_string(), VersionedKey::new("aabb", 1))]).unwrap();
        let (prepared, _) = session(
            &manager,
            &node.keypair,
            &remote,
            RemoteHello::Announce(announce(None, Some(key), None)),
        )
        .await;
        assert!(prepared, "ignore the key record without refusing ordinary calls");
        assert!(node.runtime.peer_keys(remote.public()).is_none());
        node.stop();
    }

    #[cfg(test)]
    #[tokio::test]
    async fn eight_kind_hello_is_parsed_and_stored() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("eight-kinds", None, &[(remote.public(), None)]);
        let manager = node.manager_for(remote.public());
        let record =
            KeyRecord::new((0..8).map(|index| (format!("kind_{index}"), VersionedKey::new("aabb", 1))))
                .unwrap();
        let (prepared, _) = session(
            &manager,
            &node.keypair,
            &remote,
            RemoteHello::Announce(announce(None, Some(record.clone()), None)),
        )
        .await;
        assert!(prepared);
        assert_eq!(
            node.runtime.peer_keys(remote.public()).unwrap().key_record,
            Some(record)
        );
        node.stop();
    }

    /// Nine kinds exceed the reader bound, even though each kind is valid.
    #[cfg(test)]
    fn nine_kind_record() -> serde_json::Value {
        let entry = serde_json::json!({"pub": "00", "version": "1"});
        serde_json::json!({
            "keys": {
                "a": entry, "b": entry, "c": entry, "d": entry, "e": entry,
                "f": entry, "g": entry, "h": entry, "i": entry
            },
        })
    }
    /// A record over its bound fails the hello with `fed_limits_unsupported`
    /// and stores nothing, not even the in-bounds part of the hello.
    #[cfg(test)]
    #[tokio::test]
    async fn out_of_bounds_record_fails_the_hello_and_stores_nothing() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("oob", Some(ID_LOCAL), &[(remote.public(), Some(ID_X))]);
        let manager = node.manager_for(remote.public());
        let mut header: serde_json::Value = serde_json::from_slice(
            &fed_core::session::encode_hello(&remote_params(), &announce(Some(ID_Y), None, None)),
        )
        .unwrap();
        header["key_record"] = nine_kind_record();
        let (prepared, _) = session(
            &manager,
            &node.keypair,
            &remote,
            RemoteHello::Raw(serde_json::to_vec(&header).unwrap()),
        )
        .await;
        assert!(!prepared);
        assert!(!node.has_facts_row(remote.public()));
        assert_eq!(
            node.runtime.peer_keys(remote.public()),
            Some(PeerKeys {
                public_key: remote.public(),
                device_class: None,
                pairing_id: format!("{}:1", node.shared.store.incarnation()),
                machine_id: Some(ID_X.to_string()),
                key_record: None,
                registry_platform: None,
            }),
            "the contradicting id in the refused hello withheld nothing"
        );
        node.stop();
    }
    // -----------------------------------------------------------------------
    // Typed bye on a refused hello (fed-wire §6)
    // -----------------------------------------------------------------------

    /// A remote whose hello carries a key record with nine kinds, one more
    /// than the record allows.
    #[cfg(test)]
    fn over_bound_hello() -> Vec<u8> {
        let mut header: serde_json::Value = serde_json::from_slice(
            &fed_core::session::encode_hello(&remote_params(), &announce(None, None, None)),
        )
        .unwrap();
        header["key_record"] = nine_kind_record();
        serde_json::to_vec(&header).unwrap()
    }
    /// Noise-connect a pipe of `capacity` bytes per direction: the local end
    /// as a `RawConnection`, the remote end as a stream and its session.
    #[cfg(test)]
    async fn connect(
        store: &FedStore,
        local: &DeviceKeypair,
        remote: &DeviceKeypair,
        capacity: usize,
    ) -> (RawConnection, tokio::io::DuplexStream, NoiseSession) {
        let (mut a, mut b) = tokio::io::duplex(capacity);
        let pinned = [local.public()];
        let hub_attempt = store.hub_hello_attempt(remote.public()).unwrap();
        let (local_noise, remote_noise) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(local.clone()), remote.public()),
            respond(&mut b, std::sync::Arc::new(remote.clone()), &pinned),
        );
        let raw = RawConnection {
            hub_attempt,
            stream: Box::new(a),
            noise: local_noise.unwrap(),
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        };
        (raw, b, remote_noise.unwrap())
    }
    /// Read frames from the local side until it closes the pipe, returning
    /// their headers in order. A read error ends the list: it is the close.
    #[cfg(test)]
    async fn headers_until_close(
        stream: &mut tokio::io::DuplexStream,
        noise: &mut NoiseSession,
    ) -> Vec<fed_core::frame::FedHeader> {
        let mut assembler = fed_core::frame::FrameAssembler::new(DEFAULT_MAX_BODY_BYTES as usize);
        let mut headers = Vec::new();
        loop {
            let mut plaintext = Vec::new();
            if noise.recv_chunk(stream, &mut plaintext).await.is_err() {
                return headers;
            }
            let frames = assembler
                .feed(&plaintext)
                .expect("the local side sends well-formed frames");
            headers.extend(frames.into_iter().map(|frame| frame.header));
        }
    }
    /// Run the real `prepare_session`, as the dialing side, against a remote
    /// whose first frame is `first_frame_header`. Return whether the session
    /// was prepared and every frame header the remote read until the close.
    #[cfg(test)]
    async fn frames_until_close(
        manager: &ConnectionManager,
        local: &DeviceKeypair,
        remote: &DeviceKeypair,
        first_frame_header: Vec<u8>,
    ) -> (bool, Vec<fed_core::frame::FedHeader>) {
        let (raw, mut b, mut remote_noise) =
            connect(&manager.runtime.shared.store, local, remote, 1 << 20).await;
        let remote_side = async move {
            remote_noise
                .send_all(&mut b, &encode_frame(&first_frame_header, &[]).unwrap())
                .await
                .unwrap();
            tokio::time::timeout(
                Duration::from_secs(10),
                headers_until_close(&mut b, &mut remote_noise),
            )
            .await
            .expect("the local side did not close the refused session")
        };
        let (prepared, headers) = tokio::join!(manager.prepare_session(raw), remote_side);
        (prepared.is_some(), headers)
    }
    /// [`frames_until_close`] for a remote that sends a hello. The local side
    /// answers it with its own first; the headers returned are those behind it.
    #[cfg(test)]
    async fn frames_after_hello(
        manager: &ConnectionManager,
        local: &DeviceKeypair,
        remote: &DeviceKeypair,
        remote_hello: Vec<u8>,
    ) -> (bool, Vec<fed_core::frame::FedHeader>) {
        let (prepared, mut headers) =
            frames_until_close(manager, local, remote, remote_hello).await;
        assert!(
            matches!(headers.first(), Some(fed_core::frame::FedHeader::Hello(_))),
            "the local side's first frame is its hello: {headers:?}"
        );
        headers.remove(0);
        (prepared, headers)
    }
    #[cfg(test)]
    fn assert_single_bye(headers: &[fed_core::frame::FedHeader], expected_code: &str) {
        match headers {
            [fed_core::frame::FedHeader::Bye { code, .. }] => assert_eq!(code, expected_code),
            other => {
                panic!("expected exactly one bye {expected_code:?} before the close, got {other:?}")
            }
        }
    }
    /// An introduced computer that can't read its machine id for a moment stays
    /// paired and proves itself with a later hello. Until then it gets nothing.
    /// Another id ends the pairing.
    #[cfg(test)]
    #[tokio::test]
    async fn an_introduced_computer_that_names_no_machine_id_stays_paired_and_is_refused() {
        let remote = DeviceKeypair::generate().unwrap();
        let key = remote.public();
        for (later, stays) in [(ID_X, true), (ID_Y, false)] {
            let mut node = node("introduced-id", None, &[(key, Some(ID_X))]);
            rusqlite::Connection::open(store_path(&node.root))
                .unwrap()
                .execute(
                    "INSERT INTO introduced_computers (peer_pubkey_hex, pairing_generation,
                         introducer_key, introducer_pairing_id, introduction_id)
                     SELECT peer_pubkey_hex, ceremony_counter, ?2, 'a:1', ?3 FROM roster
                     WHERE peer_pubkey_hex = ?1",
                    [key.to_hex(), "0a".repeat(32), "0b".repeat(16)],
                )
                .unwrap();
            let store = Arc::clone(&node.shared.store);
            let manager = node.manager_for(key);
            let nameless =
                fed_core::session::encode_hello(&remote_params(), &HelloAnnouncement::default());
            for _ in 0..2 {
                let (prepared, headers) =
                    frames_after_hello(&manager, &node.keypair, &remote, nameless.clone()).await;
                assert!(!prepared);
                assert_single_bye(&headers, MACHINE_UNPROVEN_BYE);
                assert!(store
                    .roster_entry(key)
                    .unwrap()
                    .is_some_and(|entry| entry.effective_verified()));
                assert!(store.introduced_machine_unproven(key).unwrap());
            }
            let (prepared, _) = session(
                &manager,
                &node.keypair,
                &remote,
                RemoteHello::Announce(announce(Some(later), None, None)),
            )
            .await;
            assert_eq!(prepared, stays);
            assert!(!store.introduced_machine_unproven(key).unwrap());
            assert_eq!(store.roster_entry(key).unwrap().is_some(), stays);
            node.stop();
        }
    }

    /// A hello over a bound is refused with `bye {code:"fed_limits_unsupported"}`
    /// before the close, so the remote learns why rather than seeing a drop.
    #[cfg(test)]
    #[tokio::test]
    async fn over_bound_hello_is_refused_with_a_limits_bye() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("bye-limits", None, &[(remote.public(), None)]);
        let manager = node.manager_for(remote.public());
        let (prepared, headers) =
            frames_after_hello(&manager, &node.keypair, &remote, over_bound_hello()).await;
        assert!(!prepared);
        assert_single_bye(&headers, "fed_limits_unsupported");
        node.stop();
    }
    /// A hello sharing no version with us is refused with
    /// `bye {code:"fed_version_unsupported"}` before the close.
    #[cfg(test)]
    #[tokio::test]
    async fn hello_without_a_common_version_is_refused_with_a_version_bye() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("bye-version", None, &[(remote.public(), None)]);
        let manager = node.manager_for(remote.public());
        let mut header: serde_json::Value = serde_json::from_slice(
            &fed_core::session::encode_hello(&remote_params(), &announce(None, None, None)),
        )
        .unwrap();
        header["versions"] = serde_json::json!([99]);
        let (prepared, headers) = frames_after_hello(
            &manager,
            &node.keypair,
            &remote,
            serde_json::to_vec(&header).unwrap(),
        )
        .await;
        assert!(!prepared);
        assert_single_bye(&headers, "fed_version_unsupported");
        node.stop();
    }
    /// An empty `ledger_epoch` is one of fed-wire section 6's range checks, so
    /// it is refused with `bye {code:"fed_limits_unsupported"}` like the others,
    /// rather than closing as a malformed header with no reason.
    #[cfg(test)]
    #[tokio::test]
    async fn hello_with_an_empty_ledger_epoch_is_refused_with_a_limits_bye() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("bye-empty-epoch", None, &[(remote.public(), None)]);
        let manager = node.manager_for(remote.public());
        let mut header: serde_json::Value = serde_json::from_slice(
            &fed_core::session::encode_hello(&remote_params(), &announce(None, None, None)),
        )
        .unwrap();
        header["ledger_epoch"] = serde_json::json!("");
        let (prepared, headers) = frames_after_hello(
            &manager,
            &node.keypair,
            &remote,
            serde_json::to_vec(&header).unwrap(),
        )
        .await;
        assert!(!prepared);
        assert_single_bye(&headers, "fed_limits_unsupported");
        node.stop();
    }
    /// An authenticated non-hello first frame gets the protocol-violation bye
    /// before close; it cannot establish a session or authorize any data traffic.
    /// The dialing side sends its hello only as the answer to one, so the bye
    /// is its only frame.
    #[cfg(test)]
    #[tokio::test]
    async fn non_hello_first_frame_gets_a_protocol_violation_bye() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("bye-protocol", None, &[(remote.public(), None)]);
        let manager = node.manager_for(remote.public());
        let (prepared, headers) = frames_until_close(
            &manager,
            &node.keypair,
            &remote,
            fed_core::session::keepalive_header(None),
        )
        .await;
        assert!(!prepared);
        assert_single_bye(&headers, "fed_protocol_violation");
        node.stop();
    }
    /// A remote that stops reading cannot hold a refusal open: the bye write
    /// is cut off at its bound and `prepare_session` returns.
    #[cfg(test)]
    #[tokio::test]
    async fn refusal_bye_to_a_peer_that_never_reads_is_bounded() {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node("bye-bounded", None, &[(remote.public(), None)]);
        let manager = node.manager_for(remote.public());
        // A pipe too small to hold the bye record, so its write blocks until
        // the remote reads, which it never does after taking our hello.
        let (raw, mut b, mut remote_noise) =
            connect(&node.shared.store, &node.keypair, &remote, 64).await;
        let remote_side = async move {
            // The accepting side's hello goes first.
            remote_noise
                .send_all(&mut b, &encode_frame(&over_bound_hello(), &[]).unwrap())
                .await
                .unwrap();
            let mut assembler =
                fed_core::frame::FrameAssembler::new(DEFAULT_MAX_BODY_BYTES as usize);
            loop {
                let mut plaintext = Vec::new();
                remote_noise
                    .recv_chunk(&mut b, &mut plaintext)
                    .await
                    .unwrap();
                if !assembler.feed(&plaintext).unwrap().is_empty() {
                    break;
                }
            }
            // Hand the open, unread pipe back so it outlives the refusal.
            (b, remote_noise)
        };
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            fed_core::session::BYE_WRITE_TIMEOUT + Duration::from_secs(5),
            async { tokio::join!(manager.prepare_session(raw), remote_side) },
        )
        .await;
        let elapsed = started.elapsed();
        let (prepared, _held_open) =
            outcome.expect("a peer that never reads held the hello refusal open");
        assert!(prepared.is_none());
        // The write really blocked: returning sooner would mean the bye fit
        // in the pipe and the bound was never exercised.
        assert!(
            elapsed >= fed_core::session::BYE_WRITE_TIMEOUT,
            "the refusal returned after {elapsed:?}, before the write bound"
        );
        node.stop();
    }
    // -----------------------------------------------------------------------
    // T4: a session never binds
    // -----------------------------------------------------------------------

    #[cfg(test)]
    #[tokio::test]
    async fn t4_session_never_binds_a_machine_id() {
        let unbound = DeviceKeypair::generate().unwrap();
        let bound = DeviceKeypair::generate().unwrap();
        let owner = DeviceKeypair::generate().unwrap();
        let squatter = DeviceKeypair::generate().unwrap();
        let mut node = node(
            "t4",
            Some(ID_LOCAL),
            &[
                (unbound.public(), None),
                (bound.public(), Some(ID_X)),
                (owner.public(), Some(ID_Z)),
                (squatter.public(), Some(ID_Y)),
            ],
        );

        // An unbound row announcing an id no row holds: nothing is stored, no
        // name is served, and the row stays unbound. (An id another row holds
        // would be refused by the unique index even if a session tried to
        // bind it, which would hide the binding this checks for.)
        let manager = node.manager_for(unbound.public());
        let (prepared, _) = session(
            &manager,
            &node.keypair,
            &unbound,
            RemoteHello::Announce(announce(Some(ID_W), None, None)),
        )
        .await;
        assert!(prepared, "the session goes on");
        assert!(!node.has_facts_row(unbound.public()));
        assert_eq!(node.runtime.peer_keys(unbound.public()), None);
        let read = node
            .shared
            .store
            .learned_facts_read(unbound.public())
            .unwrap()
            .unwrap();
        assert_eq!(read.bound_machine_id, None, "a session bound an id");

        // A row bound to X announcing Y: the name is withheld, health warns
        // naming the row and both ids, and the session goes on.
        let manager = node.manager_for(bound.public());
        assert_eq!(
            node.runtime
                .peer_keys(bound.public())
                .unwrap()
                .machine_id
                .as_deref(),
            Some(ID_X)
        );
        let (prepared, _) = session(
            &manager,
            &node.keypair,
            &bound,
            RemoteHello::Announce(announce(Some(ID_Y), None, None)),
        )
        .await;
        assert!(prepared, "a contradiction does not refuse the session");
        assert_eq!(node.runtime.peer_keys(bound.public()), None);
        let conflicts = node.identity_health()["machine_id_conflicts"].clone();
        assert_eq!(
            conflicts,
            serde_json::json!([{
                "peer": "p1",
                "fingerprint": bound.public().fingerprint(),
                "bound": ID_X,
                "announced": ID_Y,
            }])
        );

        // A squatter announcing the owner's Z: only the squatter's name is
        // withheld, and the owner's row still serves Z.
        let manager = node.manager_for(squatter.public());
        let (prepared, _) = session(
            &manager,
            &node.keypair,
            &squatter,
            RemoteHello::Announce(announce(Some(ID_Z), None, None)),
        )
        .await;
        assert!(prepared);
        assert_eq!(node.runtime.peer_keys(squatter.public()), None);
        assert_eq!(
            node.runtime
                .peer_keys(owner.public())
                .unwrap()
                .machine_id
                .as_deref(),
            Some(ID_Z)
        );
        let served: Vec<PublicKey> = node
            .runtime
            .peer_keys_read().unwrap()
            .into_iter()
            .map(|keys| keys.public_key)
            .collect();
        assert_eq!(served, vec![owner.public()]);
        node.stop();
    }
    // -----------------------------------------------------------------------
    // T11: the echo is scoped to the echoing peer and to the echoed kind
    // -----------------------------------------------------------------------

    #[cfg(test)]
    fn echo_entry(fingerprint: String, peer: &str, kind: &str, n: &str) -> serde_json::Value {
        serde_json::json!({"peer": peer, "fingerprint": fingerprint, "kind": kind, "n": n})
    }
    #[cfg(test)]
    #[tokio::test]
    async fn t11_echo_withholds_from_that_peer_only_and_lists_each_n() {
        let first = DeviceKeypair::generate().unwrap();
        let second = DeviceKeypair::generate().unwrap();
        let mut node = node(
            "t11",
            Some(ID_LOCAL),
            &[(first.public(), None), (second.public(), None)],
        );
        let own = record(2, "a1a1");
        node.set_class(first.public(), DeviceClass::Computer);
        node.set_class(second.public(), DeviceClass::Computer);
        node.set_own_record(Some(own.clone()));
        let first_manager = node.manager_for(first.public());
        let second_manager = node.manager_for(second.public());
        assert!(!node.shared.health.status().1, "healthy before any echo");

        // The first peer echoes 5 for both kinds, above the 2 this machine
        // serves. Its current hello already carried the record.
        let both_at_five = seen(&[("seal_x25519", 5), ("msgsig_ed25519", 5)]);
        let (_, heard) = session(
            &first_manager,
            &node.keypair,
            &first,
            RemoteHello::Announce(announce(None, None, Some(both_at_five.clone()))),
        )
        .await;
        assert_eq!(
            heard.unwrap().unwrap().peer_announcement.key_record,
            Some(own.clone())
        );
        assert!(
            node.shared.health.status().1,
            "the first echo degrades health"
        );
        let first_fp = first.public().fingerprint();
        assert_eq!(
            node.identity_health()["key_record_echoes"],
            serde_json::json!([
                echo_entry(first_fp.clone(), "p0", "msgsig_ed25519", "5"),
                echo_entry(first_fp.clone(), "p0", "seal_x25519", "5"),
            ])
        );

        // From its next session, the first peer no longer receives either
        // kind; the second peer still receives the whole record.
        let (_, heard) = session(
            &first_manager,
            &node.keypair,
            &first,
            RemoteHello::Announce(announce(None, None, Some(both_at_five))),
        )
        .await;
        assert_eq!(heard.unwrap().unwrap().peer_announcement.key_record, None);
        let (_, heard) = session(
            &second_manager,
            &node.keypair,
            &second,
            RemoteHello::Announce(HelloAnnouncement::default()),
        )
        .await;
        assert_eq!(
            heard.unwrap().unwrap().peer_announcement.key_record,
            Some(own.clone())
        );

        // A second peer echoing a larger n is listed with its own n, and the
        // first peer's entries are unchanged.
        session(
            &second_manager,
            &node.keypair,
            &second,
            RemoteHello::Announce(announce(None, None, Some(seen(&[("seal_x25519", 9)])))),
        )
        .await;
        let mut expected = vec![
            echo_entry(first_fp.clone(), "p0", "msgsig_ed25519", "5"),
            echo_entry(first_fp.clone(), "p0", "seal_x25519", "5"),
            echo_entry(second.public().fingerprint(), "p1", "seal_x25519", "9"),
        ];
        expected.sort_by_key(|value| {
            (
                value["fingerprint"].as_str().unwrap().to_string(),
                value["kind"].as_str().unwrap().to_string(),
            )
        });
        assert_eq!(
            node.identity_health()["key_record_echoes"],
            serde_json::Value::Array(expected)
        );
        node.stop();
    }
    /// An echo above the served version for ONE kind withholds that kind
    /// only: the other kind, echoed at the version served, is still
    /// announced to the same peer, and health lists only the echoed kind.
    #[cfg(test)]
    #[tokio::test]
    async fn echo_above_one_kind_withholds_that_kind_only() {
        let peer = DeviceKeypair::generate().unwrap();
        let mut node = node("echo-per-kind", Some(ID_LOCAL), &[(peer.public(), None)]);
        node.set_class(peer.public(), DeviceClass::Computer);
        let own = record(2, "a1a1");
        node.set_own_record(Some(own.clone()));
        let manager = node.manager_for(peer.public());
        let echo = seen(&[("seal_x25519", 5), ("msgsig_ed25519", 2)]);
        let (_, heard) = session(
            &manager,
            &node.keypair,
            &peer,
            RemoteHello::Announce(announce(None, None, Some(echo.clone()))),
        )
        .await;
        assert_eq!(
            heard.unwrap().unwrap().peer_announcement.key_record,
            Some(own.clone()),
            "the echo takes effect from the next session"
        );
        let (prepared, heard) = session(
            &manager,
            &node.keypair,
            &peer,
            RemoteHello::Announce(announce(None, None, Some(echo))),
        )
        .await;
        assert!(prepared);
        let announced = heard.unwrap().unwrap().peer_announcement.key_record;
        assert_eq!(
            announced,
            Some(
                KeyRecord::new([("msgsig_ed25519".to_string(), VersionedKey::new("5151", 2))])
                    .unwrap()
            ),
            "only seal_x25519 is withheld; msgsig_ed25519 is still announced"
        );
        assert_eq!(
            node.identity_health()["key_record_echoes"],
            serde_json::json!([echo_entry(
                peer.public().fingerprint(),
                "p0",
                "seal_x25519",
                "5"
            )])
        );
        node.stop();
    }
    /// While this machine serves nothing of a kind (the vault is down, or it
    /// serves only other kinds), a peer's echo of that kind is not compared:
    /// health stays healthy and lists no echo, because rotating above it is
    /// not the fix and nothing is being announced to withhold.
    #[cfg(test)]
    #[tokio::test]
    async fn echo_of_a_kind_this_machine_serves_nothing_of_raises_no_alarm() {
        let peer = DeviceKeypair::generate().unwrap();
        let mut node = node("echo-unserved", Some(ID_LOCAL), &[(peer.public(), None)]);
        let manager = node.manager_for(peer.public());
        let echo = seen(&[("msgsig_ed25519", 5)]);
        let seal_only =
            KeyRecord::new([("seal_x25519".to_string(), VersionedKey::new("a1a1", 2))]).unwrap();
        for (case, own) in [("vault down", None), ("msgsig not served", Some(seal_only))] {
            node.set_own_record(own);
            let (prepared, _) = session(
                &manager,
                &node.keypair,
                &peer,
                RemoteHello::Announce(announce(None, None, Some(echo.clone()))),
            )
            .await;
            assert!(prepared, "{case}");
            assert!(
                !node.shared.health.status().1,
                "{case}: an echo of an unserved kind degraded health"
            );
            assert_eq!(
                node.identity_health()["key_record_echoes"],
                serde_json::json!([]),
                "{case}"
            );
        }
        node.stop();
    }
    // -----------------------------------------------------------------------
    // This machine's own record, read from the vault
    // -----------------------------------------------------------------------

    /// A stand-in for claustrum's management surface: it answers
    /// `credential.status` and `credential.public_key` for `signing:msgsig`
    /// in the vault's reply shapes while `key` is set, and fails every call
    /// while it is not, as an absent vault does.
    #[cfg(test)]
    struct FakeVault {
        key: std::sync::Mutex<Option<(String, serde_json::Value)>>,
        transfer: std::sync::Mutex<Option<(String, serde_json::Value)>>,
        epoch_wrap: std::sync::Mutex<Option<(String, serde_json::Value)>>,
        fleet_record: std::sync::Mutex<Option<(String, serde_json::Value)>>,
        bus_seal: std::sync::Mutex<Option<(String, serde_json::Value)>>,
    }
    #[cfg(test)]
    impl FakeVault {
        fn serving(public: &str, version: serde_json::Value) -> Self {
            Self {
                key: std::sync::Mutex::new(Some((public.to_string(), version))),
                transfer: std::sync::Mutex::new(None),
                epoch_wrap: std::sync::Mutex::new(None),
                fleet_record: std::sync::Mutex::new(None),
                bus_seal: std::sync::Mutex::new(None),
            }
        }

        fn set(&self, key: Option<(&str, serde_json::Value)>) {
            *self.key.lock().unwrap() = key.map(|(public, version)| (public.to_string(), version));
        }
    }
    #[cfg(test)]
    #[async_trait::async_trait]
    impl crate::subc::LocalManagementCall for FakeVault {
        async fn call_management(
            &self,
            module_id: &str,
            body: Vec<u8>,
            _deadline: Duration,
        ) -> Result<Vec<u8>, String> {
            assert_eq!(module_id, "claustrum");
            let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let credential_id = request["params"]["credential_id"].as_str().unwrap();
            let key = match credential_id {
                "signing:msgsig" => &self.key,
                "kem:vault-transfer:1" => &self.transfer,
                "kem:fleet-epoch-wrap:1" => &self.epoch_wrap,
                "signing:fleet-record:1" => &self.fleet_record,
                "kem:bus-seal:1" => &self.bus_seal,
                other => panic!("unexpected credential {other}"),
            };
            let Some((public, version)) = key.lock().unwrap().clone() else {
                return Err("target module claustrum is not available".to_string());
            };
            let result = match request["method"].as_str().unwrap() {
                "credential.status" => serde_json::json!({
                    "ready": true,
                    "last_error_code": null,
                    "lease_held": false,
                    "credential_id": credential_id,
                    "record_version": version,
                    "stale_pending": false,
                }),
                "credential.public_key" => serde_json::json!({
                    "public_key_hex": public,
                    "key_id": "k1",
                    "algorithm": "ed25519",
                }),
                other => panic!("unexpected vault method {other}"),
            };
            Ok(serde_json::to_vec(&serde_json::json!({ "result": result })).unwrap())
        }
    }
    #[cfg(test)]
    fn msgsig_only(public: &str, version: u64) -> KeyRecord {
        KeyRecord::new([(
            "msgsig_ed25519".to_string(),
            VersionedKey::new(public, version),
        )])
        .unwrap()
    }
    #[cfg(test)]
    #[tokio::test]
    async fn fleet_keys_are_announced_stored_and_omitted_independently() {
        let peer = DeviceKeypair::generate().unwrap();
        let mut node = node("fleet-keys", Some(ID_LOCAL), &[(peer.public(), None)]);
        node.set_class(peer.public(), DeviceClass::Computer);
        let source = Arc::new(VaultOwnKeyRecord::default());
        node.shared.health.set_own_key_record_source(source.clone());
        let manager = node.manager_for(peer.public());
        let vault = FakeVault::serving("abcd", serde_json::json!(7));
        *vault.transfer.lock().unwrap() = Some(("0011".into(), serde_json::json!(3)));
        for (wrap, signing) in [
            (Some(11), Some(13)),
            (Some(12), Some(13)),
            (None, Some(14)),
            (None, None),
        ] {
            *vault.epoch_wrap.lock().unwrap() = wrap.map(|v| ("2233".into(), serde_json::json!(v)));
            *vault.fleet_record.lock().unwrap() =
                signing.map(|v| ("4455".into(), serde_json::json!(v)));
            source.refresh(&vault).await;
            let mut expected = vec![
                (MSGSIG_KIND.to_string(), VersionedKey::new("abcd", 7)),
                (
                    VAULT_TRANSFER_KIND.to_string(),
                    VersionedKey::new("0011", 3),
                ),
            ];
            if let Some(version) = wrap {
                expected.push((
                    FLEET_EPOCH_WRAP_KIND.to_string(),
                    VersionedKey::new("2233", version),
                ));
            }
            if let Some(version) = signing {
                expected.push((
                    FLEET_RECORD_KIND.to_string(),
                    VersionedKey::new("4455", version),
                ));
            }
            let expected = KeyRecord::new(expected).unwrap();
            assert_eq!(source.current(), Some(expected.clone()));
            let (prepared, heard) = session(
                &manager,
                &node.keypair,
                &peer,
                RemoteHello::Announce(announce(None, Some(expected.clone()), None)),
            )
            .await;
            assert!(prepared);
            assert_eq!(
                heard.unwrap().unwrap().peer_announcement.key_record,
                Some(expected)
            );
        }
        let stored = node
            .runtime
            .peer_keys(peer.public())
            .unwrap()
            .key_record
            .unwrap();
        assert_eq!(
            stored.get(FLEET_EPOCH_WRAP_KIND),
            Some(&VersionedKey::new("2233", 12))
        );
        assert_eq!(
            stored.get(FLEET_RECORD_KIND),
            Some(&VersionedKey::new("4455", 14))
        );
        node.stop();
    }

    #[cfg(test)]
    #[tokio::test]
    async fn peer_keys_pairing_identity_and_keys_share_the_store_snapshot() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let node = node("pairing-snapshot", None, &[(peer, None)]);
        let store = &node.shared.store;
        store
            .record_session_facts(
                peer,
                1,
                fed_store::store::HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(1),
                },
                &announce(None, Some(record(1, "aabb")), None),
                unix_now_ms(),
            )
            .unwrap();
        let before = serve_peer_keys_with(store, peer, &node.admission(peer), || {
            pair(&node.root, peer, None);
            let entry = store.roster_entry(peer).unwrap().unwrap();
            crate::store::roster_cli_set_class(
                &store_path(&node.root),
                peer,
                entry.roster_version,
                None,
                "phone",
            )
            .unwrap();
            store
                .record_session_facts(
                    peer,
                    2,
                    fed_store::store::HubHelloAttempt {
                        role_revision: 0,
                        pairing: Some(2),
                    },
                    &announce(None, Some(record(2, "ccdd")), None),
                    unix_now_ms(),
                )
                .unwrap();
            Ok(None)
        })
        .unwrap();
        assert_eq!(before.device_class, None);
        assert_eq!(before.pairing_id, format!("{}:1", store.incarnation()));
        assert_eq!(before.key_record, Some(record(1, "aabb")));
        let after = node.runtime.peer_keys(peer).unwrap();
        assert_eq!(after.device_class, Some(DeviceClass::Phone));
        assert_eq!(after.pairing_id, format!("{}:2", store.incarnation()));
        assert_eq!(after.key_record, Some(record(2, "ccdd")));
        node.stop();
    }

    #[cfg(test)]
    #[tokio::test]
    async fn own_transfer_key_is_announced_rotated_and_omitted_independently() {
        let peer = DeviceKeypair::generate().unwrap();
        let mut node = node("own-transfer", Some(ID_LOCAL), &[(peer.public(), None)]);
        node.set_class(peer.public(), DeviceClass::Computer);
        let source = Arc::new(VaultOwnKeyRecord::default());
        node.shared.health.set_own_key_record_source(source.clone());
        let manager = node.manager_for(peer.public());
        let vault = FakeVault::serving("abcd", serde_json::json!(7));
        for value in [Some(("0011", 3)), Some(("2233", 4)), None] {
            *vault.transfer.lock().unwrap() =
                value.map(|(public, version)| (public.into(), serde_json::json!(version)));
            source.refresh(&vault).await;
            let (prepared, heard) = session(
                &manager,
                &node.keypair,
                &peer,
                RemoteHello::Announce(HelloAnnouncement::default()),
            )
            .await;
            assert!(prepared);
            let record = heard
                .unwrap()
                .unwrap()
                .peer_announcement
                .key_record
                .unwrap();
            assert_eq!(record.get(MSGSIG_KIND), Some(&VersionedKey::new("abcd", 7)));
            assert_eq!(
                record.get(VAULT_TRANSFER_KIND),
                value
                    .map(|(public, version)| VersionedKey::new(public, version))
                    .as_ref()
            );
        }
        *vault.transfer.lock().unwrap() = Some(("4455".into(), serde_json::json!(5)));
        vault.set(None);
        source.refresh(&vault).await;
        assert_eq!(source.current().unwrap().keys().len(), 1);
        *vault.transfer.lock().unwrap() = None;
        source.refresh(&vault).await;
        assert_eq!(source.current(), None);
        node.stop();
    }
    /// With the vault answering, the hello announces `msgsig_ed25519` at the
    /// vault's `record_version`, and follows a rotation on the next read.
    /// With the vault failing, the hello announces no record at all, never
    /// the value read before the failure, and the session still establishes.
    #[cfg(test)]
    #[tokio::test]
    async fn own_record_follows_the_vault_and_announces_nothing_after_a_failed_read() {
        let peer = DeviceKeypair::generate().unwrap();
        let mut node = node("own-vault", Some(ID_LOCAL), &[(peer.public(), None)]);
        node.set_class(peer.public(), DeviceClass::Computer);
        let source = Arc::new(VaultOwnKeyRecord::default());
        node.shared
            .health
            .set_own_key_record_source(Arc::clone(&source) as Arc<dyn OwnKeyRecordSource>);
        let manager = node.manager_for(peer.public());
        let announced = |heard: Option<Result<NegotiatedSession, HelloError>>| {
            heard
                .unwrap()
                .expect("the peer accepts our hello")
                .peer_announcement
                .key_record
        };

        let vault = FakeVault::serving("abcd", serde_json::json!(7));
        source.refresh(&vault).await;
        let (prepared, heard) = session(
            &manager,
            &node.keypair,
            &peer,
            RemoteHello::Announce(HelloAnnouncement::default()),
        )
        .await;
        assert!(prepared);
        assert_eq!(announced(heard), Some(msgsig_only("abcd", 7)));

        // A rotation is announced from the next read, without a restart.
        vault.set(Some(("beef", serde_json::json!(8))));
        source.refresh(&vault).await;
        let (_, heard) = session(
            &manager,
            &node.keypair,
            &peer,
            RemoteHello::Announce(HelloAnnouncement::default()),
        )
        .await;
        assert_eq!(announced(heard), Some(msgsig_only("beef", 8)));

        // The vault goes away: nothing is announced, and federation goes on.
        vault.set(None);
        source.refresh(&vault).await;
        let (prepared, heard) = session(
            &manager,
            &node.keypair,
            &peer,
            RemoteHello::Announce(HelloAnnouncement::default()),
        )
        .await;
        assert!(prepared, "a vault failure never refuses a session");
        assert_eq!(
            announced(heard),
            None,
            "a cached key was announced after a failed read"
        );
        node.stop();
    }
    /// A `record_version` that is not an unsigned integer within 2^63-1 is
    /// refused: nothing is announced for it.
    #[cfg(test)]
    #[tokio::test]
    async fn a_vault_version_that_is_not_an_unsigned_integer_is_not_announced() {
        let source = VaultOwnKeyRecord::default();
        let vault = FakeVault::serving("abcd", serde_json::json!(7));
        source.refresh(&vault).await;
        assert_eq!(source.current(), Some(msgsig_only("abcd", 7)));
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("7"),
            serde_json::json!(null),
            serde_json::json!(9_223_372_036_854_775_808u64),
        ] {
            vault.set(Some(("abcd", bad.clone())));
            source.refresh(&vault).await;
            assert_eq!(source.current(), None, "record_version {bad} was announced");
        }
        vault.set(Some((
            "abcd",
            serde_json::json!(9_223_372_036_854_775_807u64),
        )));
        source.refresh(&vault).await;
        assert_eq!(source.current(), Some(msgsig_only("abcd", i64::MAX as u64)));
        // A public half the wire could not carry is refused the same way.
        vault.set(Some(("ABCD", serde_json::json!(7))));
        source.refresh(&vault).await;
        assert_eq!(source.current(), None);
    }
    /// A successful read is logged once when the record starts being
    /// announced, and again only after a failure; a periodic re-read of the
    /// same record is silent. The start line is what shows, on a live daemon,
    /// that the vault read worked at all.
    #[cfg(test)]
    #[tokio::test]
    async fn announcing_the_own_key_record_is_logged_once_per_start() {
        // Use the binary's shared global log sink. A thread-scoped subscriber
        // here lost lines intermittently when parallel tests installed or
        // registered against the global dispatcher at the same moment.
        // Other tests share the sink, so match only lines carrying this
        // test's own version number.
        const VERSION: u64 = 7_441_903;
        let mark = crate::rdv_control::install_test_logger();
        let first_start = "read this machine's signing key from the vault";
        let recovery = "readable from the vault again";

        let source = VaultOwnKeyRecord::default();
        let vault = FakeVault::serving("abcd", serde_json::json!(VERSION));
        source.refresh(&vault).await;
        source.refresh(&vault).await;
        vault.set(None);
        source.refresh(&vault).await;
        vault.set(Some(("abcd", serde_json::json!(VERSION))));
        source.refresh(&vault).await;
        source.refresh(&vault).await;

        let tag = format!("version={VERSION}");
        let ours: Vec<String> = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .map(|record| record.message)
            .filter(|message| message.contains(&tag))
            .collect();
        let count = |phrase: &str| ours.iter().filter(|m| m.contains(phrase)).count();
        assert_eq!(count(first_start), 1, "{ours:?}");
        assert_eq!(count(recovery), 1, "{ours:?}");
    }
    // -----------------------------------------------------------------------
    // T8: the read-time gate hides stale facts across every transition
    // -----------------------------------------------------------------------

    /// A node with one verified peer bound to X whose record is stored, and
    /// the accessor serving both before any transition.
    #[cfg(test)]
    fn node_with_served_facts(tag: &str) -> (Node, PublicKey) {
        let peer = DeviceKeypair::generate().unwrap().public();
        let node = node(tag, Some(ID_LOCAL), &[(peer, Some(ID_X))]);
        let captured = node
            .shared
            .store
            .roster_ceremony_counter(peer)
            .unwrap()
            .unwrap();
        node.shared
            .store
            .record_session_facts(
                peer,
                captured,
                fed_store::store::HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(captured),
                },
                &announce(Some(ID_X), Some(record(1, "b2b2")), None),
                unix_now_ms(),
            )
            .unwrap();
        assert_eq!(
            node.runtime.peer_keys(peer),
            Some(PeerKeys {
                public_key: peer,
                device_class: None,
                pairing_id: format!("{}:{captured}", node.shared.store.incarnation()),
                machine_id: Some(ID_X.to_string()),
                key_record: Some(record(1, "b2b2")),
                registry_platform: None,
            }),
            "{tag}: served before the transition"
        );
        (node, peer)
    }
    #[cfg(test)]
    fn org_entry(membership: OrgMembership, anchor_ms: Option<u64>) -> RosterEntry {
        let mut entry = RosterEntry::local(LocalTrust::Verified, 0);
        entry.provenance = Provenance::OrgGrant(membership);
        entry.org = Some("org-n1".to_string());
        entry.account = Some("account-n1".to_string());
        entry.membership_epoch = Some(1);
        entry.grant_ref = Some("grant-n1".to_string());
        entry.session_assertion_anchor_ms = anchor_ms;
        entry
    }
    /// Commit `entry` durably and publish it to the running admission, as a
    /// roster transition does.
    #[cfg(test)]
    fn transition(node: &Node, peer: PublicKey, entry: RosterEntry) {
        let committed = node.shared.store.roster_commit(peer, entry).unwrap();
        node.runtime.publish_roster_entry_startup(peer, committed);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn t8_gate_hides_facts_across_every_transition_and_keeps_the_row() {
        type Transition = (&'static str, fn(&Node, PublicKey));
        let transitions: [Transition; 8] = [
            ("pending reset", |node, peer| {
                transition(node, peer, RosterEntry::local(LocalTrust::Pending, 0))
            }),
            ("org suspension", |node, peer| {
                transition(
                    node,
                    peer,
                    org_entry(OrgMembership::Suspended, Some(unix_now_ms())),
                )
            }),
            ("tombstone", |node, peer| {
                node.admission(peer).publish_tombstone()
            }),
            ("roster_commit upsert", |node, peer| {
                node.shared
                    .store
                    .roster_commit(peer, RosterEntry::local(LocalTrust::Revoked, 0))
                    .unwrap();
            }),
            ("roster_commit_with_exposure upsert", |node, peer| {
                node.shared
                    .store
                    .roster_commit_with_exposure(peer, RosterEntry::local(LocalTrust::Pending, 0))
                    .unwrap();
            }),
            ("local membership fence", |node, _| {
                node.runtime.publish_roster_entry_startup(
                    node.keypair.public(),
                    org_entry(OrgMembership::Suspended, Some(unix_now_ms())),
                );
                assert!(!node.shared.local_membership.allows_new());
            }),
            ("membership latched", |node, peer| {
                node.admission(peer)
                    .state
                    .lock()
                    .unwrap()
                    .membership_latched = true;
            }),
            ("stale org grant", |node, peer| {
                transition(node, peer, org_entry(OrgMembership::Member, Some(1)))
            }),
        ];
        // Every transition is checked before failing, so a failure names each
        // transition whose stale facts were served, not just the first.
        let mut served = Vec::new();
        for (name, apply) in transitions {
            let tag = name.replace(' ', "-");
            let (node, peer) = node_with_served_facts(&tag);
            apply(&node, peer);
            if node.runtime.peer_keys(peer).is_some() || !node.runtime.peer_keys_read().unwrap().is_empty() {
                served.push(name);
            }
            assert!(
                node.has_facts_row(peer),
                "{name}: the row must still exist, so the gate is what hid it"
            );
            node.stop();
        }
        assert!(served.is_empty(), "stale facts served after: {served:?}");
    }
    // -----------------------------------------------------------------------
    // T10: two nodes exchange ids and records over a real session
    // -----------------------------------------------------------------------

    #[cfg(test)]
    #[tokio::test]
    async fn t10_ids_and_records_survive_a_restart_with_the_peer_offline() {
        const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let key_a = Arc::new(DeviceKeypair::generate().unwrap());
        let key_b = Arc::new(DeviceKeypair::generate().unwrap());
        let (root_a, root_b) = (temp_root("t10-a"), temp_root("t10-b"));
        for (root, own, peer, peer_id) in [
            (&root_a, ID_A, key_b.public(), ID_B),
            (&root_b, ID_B, key_a.public(), ID_A),
        ] {
            open_store(root)
                .record_machine_id(&MachineId::parse(own).unwrap())
                .unwrap();
            pair(root, peer, Some(peer_id));
        }
        let mut node_a = Node::start(&root_a, Arc::clone(&key_a), &[key_b.public()]);
        let mut node_b = Node::start(&root_b, Arc::clone(&key_b), &[key_a.public()]);
        node_a.set_class(key_b.public(), DeviceClass::Computer);
        node_b.set_class(key_a.public(), DeviceClass::Computer);
        let (record_a, record_b) = (record(1, "a0a0"), record(4, "b0b0"));
        node_a.set_own_record(Some(record_a.clone()));
        node_b.set_own_record(Some(record_b.clone()));
        let manager_a = node_a.manager_for(key_b.public());
        let manager_b = node_b.manager_for(key_a.public());

        let (mut stream_a, mut stream_b) = tokio::io::duplex(1 << 20);
        let pinned = [key_a.public()];
        let capture_a = node_a.shared.store.hub_hello_attempt(key_b.public()).unwrap();
        let capture_b = node_b.shared.store.hub_hello_attempt(key_a.public()).unwrap();
        let (noise_a, noise_b) = tokio::join!(
            initiate(&mut stream_a, std::sync::Arc::new(key_a.clone()), key_b.public()),
            respond(&mut stream_b, std::sync::Arc::new(key_b.clone()), &pinned),
        );
        let raw = |stream: tokio::io::DuplexStream, noise: NoiseSession, hub_attempt| RawConnection {
            hub_attempt,
            stream: Box::new(stream),
            noise,
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        };
        let (prepared_a, prepared_b) = tokio::join!(
            manager_a.prepare_session(raw(stream_a, noise_a.unwrap(), capture_a)),
            manager_b.prepare_session(raw(stream_b, noise_b.unwrap(), capture_b)),
        );
        assert!(prepared_a.is_some() && prepared_b.is_some());
        drop((prepared_a, prepared_b, manager_a, manager_b));

        let expect_b = PeerKeys {
            public_key: key_b.public(),
            device_class: Some(DeviceClass::Computer),
            pairing_id: format!("{}:1", node_a.shared.store.incarnation()),
            machine_id: Some(ID_B.to_string()),
            key_record: Some(record_b),
            registry_platform: None,
        };
        let expect_a = PeerKeys {
            public_key: key_a.public(),
            device_class: Some(DeviceClass::Computer),
            pairing_id: format!("{}:1", node_b.shared.store.incarnation()),
            machine_id: Some(ID_A.to_string()),
            key_record: Some(record_a),
            registry_platform: None,
        };
        assert_eq!(node_a.runtime.peer_keys_read().unwrap(), vec![expect_b.clone()]);
        assert_eq!(node_b.runtime.peer_keys_read().unwrap(), vec![expect_a.clone()]);

        // Restart each process in turn, with the other one never contacted.
        node_a.stop();
        node_b.stop();
        let (public_a, public_b) = (key_a.public(), key_b.public());
        let node_a = Node::start(&root_a, key_a, &[public_b]);
        assert_eq!(node_a.runtime.peer_keys_read().unwrap(), vec![expect_b]);
        let node_b = Node::start(&root_b, key_b, &[public_a]);
        assert_eq!(node_b.runtime.peer_keys_read().unwrap(), vec![expect_a]);
        node_a.stop();
        node_b.stop();
        std::fs::remove_dir_all(root_a).ok();
        std::fs::remove_dir_all(root_b).ok();
    }
    #[cfg(test)]
    mod peer_key_reads {
        include!("peer_key_reads_tests.rs");
    }

    #[cfg(test)]
    mod hub_announcements {
        include!("hub_announcement_tests.rs");
    }

    #[cfg(test)]
    mod app_versions {
        include!("app_version_tests.rs");
    }
