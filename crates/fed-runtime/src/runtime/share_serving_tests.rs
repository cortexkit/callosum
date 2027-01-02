use super::*;
use fed_core::share::*;
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{ready, Context as TaskContext, Poll},
};

fn operation(method: &str) -> ExposeEntry {
    ExposeEntry::Operation {
        module: "messages".into(),
        operation: method.into(),
    }
}
fn share_id(suffix: u64) -> String {
    let ms = unix_now_ms();
    format!(
        "{:08x}-{:04x}-7000-8000-{:012x}",
        ms >> 16,
        ms & 0xffff,
        suffix
    )
}
fn context(
    harness: &mut Harness,
) -> (
    SessionPreparation,
    PeerSession,
    mpsc::Receiver<SessionEvent>,
    Arc<ConsumerDispatchShared>,
) {
    context_for_module(harness, "messages")
}

fn context_for_module(
    harness: &mut Harness,
    module: &str,
) -> (
    SessionPreparation,
    PeerSession,
    mpsc::Receiver<SessionEvent>,
    Arc<ConsumerDispatchShared>,
) {
    let operation = ExposeEntry::Operation {
        module: module.into(),
        operation: "messages.send".into(),
    };
    let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, events, dispatch, link) = harness.peer_session_with_catalog_and_exposure(
        None,
        None,
        std::slice::from_ref(&operation),
        catalog,
    );
    harness.admission.lock_state().share_operations = vec![operation].into();
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
        body: b"answer".to_vec(),
        binary: false,
    });
    let context = SessionPreparation {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        admission: Arc::clone(&session.link.admission),
        execution_budget: Arc::clone(&link.execution_budget),
        share_slot: Arc::clone(&link.share_slot),
        before_hello: Arc::new(StdMutex::new(None)),
    };
    context
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(LocalCatalog {
            outbound_projection_revision: None,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            generation: 1,
            modules: Vec::new(),
        }))));
    (context, session, events, dispatch)
}
struct Phone {
    stream: DuplexStream,
    noise: NoiseSession,
    reader: RecordReader,
    assembler: FrameAssembler,
    pending: VecDeque<FedFrame>,
}
impl Phone {
    async fn open(
        context: &SessionPreparation,
        phone: &DeviceKeypair,
        relay: bool,
        kind: Option<&str>,
    ) -> Self {
        Self::open_with_claims(context, phone, relay, kind, &HelloAnnouncement::default()).await
    }

    async fn open_with_claims(
        context: &SessionPreparation,
        phone: &DeviceKeypair,
        relay: bool,
        kind: Option<&str>,
        claims: &HelloAnnouncement,
    ) -> Self {
        Self::open_with_features(context, phone, relay, kind, claims, &[FEATURE_MGMT_V1]).await
    }

    async fn open_v2(context: &SessionPreparation, phone: &DeviceKeypair) -> Self {
        Self::open_with_stream(
            context,
            phone,
            false,
            Some("share"),
            &HelloAnnouncement::default(),
            &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SHARE_V2],
            |stream, hello| {
                // This phone sends no keepalives, and on a busy machine it's silent for
                // seconds while it prepares or waits for a large call.
                hello.keepalive_interval_ms = 10_000;
                Box::new(stream)
            },
        )
        .await
    }

    async fn open_with_features(
        context: &SessionPreparation,
        phone: &DeviceKeypair,
        relay: bool,
        kind: Option<&str>,
        claims: &HelloAnnouncement,
        features: &[&str],
    ) -> Self {
        Self::open_with_stream(
            context,
            phone,
            relay,
            kind,
            claims,
            features,
            |stream, _| Box::new(stream),
        )
        .await
    }

    async fn open_with_stream(
        context: &SessionPreparation,
        phone: &DeviceKeypair,
        relay: bool,
        kind: Option<&str>,
        claims: &HelloAnnouncement,
        features: &[&str],
        wrap: impl FnOnce(DuplexStream, &mut HelloParams) -> BoxedSessionStream,
    ) -> Self {
        let (mut stream, mut server) = tokio::io::duplex(1 << 20);
        let pinned = [phone.public()];
        let hub_attempt = context
            .shared
            .store
            .hub_hello_attempt(phone.public())
            .unwrap();
        let (noise, server_noise) = tokio::join!(
            initiate(
                &mut stream,
                std::sync::Arc::new(phone.clone()),
                context.shared.keypair.public()
            ),
            respond(&mut server, context.shared.keypair.clone(), &pinned),
        );
        let mut noise = noise.unwrap();
        let mut ours = params("fed-computer:impostor", INC_B, features, 1000);
        let server = wrap(server, &mut ours);
        let mut hello: serde_json::Value =
            serde_json::from_slice(&fed_core::session::encode_hello(&ours, claims)).unwrap();
        if let Some(kind) = kind {
            hello["session_kind"] = serde_json::json!(kind);
        }
        hello["max_in_flight"] = serde_json::json!(1);
        let raw = RawConnection {
            hub_attempt,
            stream: server,
            noise: server_noise.unwrap(),
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: if relay {
                CarrierKind::RelayWs
            } else {
                CarrierKind::Tcp
            },
            remote_endpoint: RemoteEndpoint::Relay,
        };
        let header = serde_json::to_vec(&hello).unwrap();
        let ((), prepared) = tokio::join!(
            async {
                noise
                    .send_chunk(&mut stream, &encode_frame(&header, &[]).unwrap())
                    .await
                    .unwrap();
            },
            context.prepare_session(raw)
        );
        if kind == Some("share") || kind == Some("future-kind") {
            assert!(
                prepared.is_none(),
                "share hello must never become an ordinary candidate"
            );
        }
        Self {
            stream,
            noise,
            reader: RecordReader::new(),
            assembler: FrameAssembler::new(16_777_216),
            pending: VecDeque::new(),
        }
    }
    /// A phone with the current library, which runs the hello exchange itself
    /// instead of sending a made-up hello at once.
    async fn open_with_library(context: &SessionPreparation, phone: &DeviceKeypair) -> Self {
        let (mut stream, mut server) = tokio::io::duplex(1 << 20);
        let pinned = [phone.public()];
        let hub_attempt = context
            .shared
            .store
            .hub_hello_attempt(phone.public())
            .unwrap();
        let (noise, server_noise) = tokio::join!(
            initiate(
                &mut stream,
                std::sync::Arc::new(phone.clone()),
                context.shared.keypair.public()
            ),
            respond(&mut server, context.shared.keypair.clone(), &pinned),
        );
        let mut noise = noise.unwrap();
        let raw = RawConnection {
            hub_attempt,
            stream: Box::new(server),
            noise: server_noise.unwrap(),
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
        };
        let ours = params("phone", INC_B, &[FEATURE_MGMT_V1], 1000);
        let claims = HelloAnnouncement::default();
        let (hello, prepared) = tokio::join!(
            fed_core::session::exchange_share_hello(&mut stream, &mut noise, &ours, &claims,),
            context.prepare_session(raw)
        );
        assert!(hello.unwrap().quantum_safe);
        assert!(
            prepared.is_none(),
            "a share session is no ordinary candidate"
        );
        Self {
            stream,
            noise,
            reader: RecordReader::new(),
            assembler: FrameAssembler::new(16_777_216),
            pending: VecDeque::new(),
        }
    }
    async fn send(&mut self, header: &[u8], body: &[u8]) {
        let bytes = encode_frame(header, body).unwrap();
        for chunk in bytes.chunks(fed_core::transport::MAX_PLAINTEXT) {
            self.noise
                .send_chunk(&mut self.stream, chunk)
                .await
                .unwrap();
        }
    }
    async fn next(&mut self) -> FedFrame {
        timeout(Duration::from_secs(15), async {
            loop {
                if let Some(frame) = self.pending.pop_front() {
                    if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                        return frame;
                    }
                } else {
                    let mut bytes = Vec::new();
                    self.reader
                        .recv_chunk(&mut self.noise, &mut self.stream, &mut bytes)
                        .await
                        .unwrap();
                    self.pending.extend(self.assembler.feed(&bytes).unwrap());
                }
            }
        })
        .await
        .expect("share wire reply")
    }
    async fn ready(&mut self) {
        let hello = self.next().await;
        let FedHeader::Hello(hello) = hello.header else {
            panic!("hello first")
        };
        assert!(hello
            .features
            .iter()
            .any(|f| f == fed_core::session::FEATURE_SHARE_V1));
        assert_eq!(self.next().await.header, FedHeader::ShareReady);
    }
    async fn call(&mut self, id: &str, method: &str) -> FedFrame {
        self.send(
            &share_call_header(id, "messages").unwrap(),
            &serde_json::to_vec(&serde_json::json!({"method":method,"params":{}})).unwrap(),
        )
        .await;
        self.next().await
    }
}
fn error(frame: &FedFrame, code: &str, never: bool) {
    assert!(
        matches!(&frame.header, FedHeader::ShareResult { kind: ShareResultKind::Error, never_ran, .. } if *never_ran == never),
        "{frame:?}"
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"],
        code
    );
}
async fn dispatched(dispatch: &ConsumerDispatchShared, count: usize) {
    timeout(Duration::from_secs(10), async {
        while dispatch.dispatched_calls() < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

/// `share_ready` and everything after it come under the keys of the second key
/// exchange, so a phone that changed its keys can read them.
#[tokio::test]
async fn a_share_session_of_the_current_library_is_quantum_safe() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let (context, session, _events, dispatch) = context(&mut harness);
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Phone);
    harness.admission.lock_state().roster_entry = Some(entry);
    let local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "messages".into(),
            vec![],
            vec!["messages.send".into()],
        )],
    );
    harness.register_access_catalog(&session, &local);
    let mut phone = Phone::open_with_library(&context, &harness.phone_keypair).await;
    assert_eq!(phone.next().await.header, FedHeader::ShareReady);
    let frame = phone.call(&share_id(1), "messages.send").await;
    assert!(
        matches!(
            frame.header,
            FedHeader::ShareResult {
                kind: ShareResultKind::Response,
                ..
            }
        ),
        "{frame:?}"
    );
    dispatched(&dispatch, 1).await;
    phone
        .send(&fed_core::session::bye_header(BYE_SHARE_DONE, "done"), &[])
        .await;
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn peer_harness_uses_authenticated_key_and_roster_not_hello_claims() {
    let impostor = DeviceKeypair::generate().unwrap().public();
    let claims = HelloAnnouncement {
        machine_id: Some(uuid::Uuid::new_v4().simple().to_string()),
        key_record: Some(
            KeyRecord::new([(
                "vault_transfer_x25519".into(),
                fed_core::frame::VersionedKey::new(impostor.to_hex(), 99),
            )])
            .unwrap(),
        ),
        key_record_seen: Some(
            fed_core::frame::KeyRecordSeen::new([("msgsig_ed25519".into(), 99)]).unwrap(),
        ),
        hub: None,
        hub_detached: false,
        lets_you_add: None,
    };
    let hello = params(
        "reserved:claustrum fed-computer:impostor callosum-self",
        INC_B,
        &[FEATURE_MGMT_V1],
        1000,
    );
    let raw = encode_frame(&fed_core::session::encode_hello(&hello, &claims), &[]).unwrap();
    let mut harness =
        Harness::new_with_phone_hello(&[FEATURE_MGMT_V1], false, PhoneHello::Raw(raw)).await;
    assert_eq!(harness.negotiated.peer_announcement, claims);
    assert_eq!(harness.peer_public, harness.phone_keypair.public());
    assert_ne!(harness.peer_public, impostor);
    let (context, session, _events, dispatch) = context(&mut harness);
    for (class, label) in [
        (Some(DeviceClass::Computer), "computer"),
        (Some(DeviceClass::Phone), "phone"),
        (Some(DeviceClass::Sim), "sim"),
        (Some(DeviceClass::App), "app"),
        (None, "unknown"),
    ] {
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = class;
        harness.admission.lock_state().roster_entry = Some(entry);
        let local = sender_local_catalog(
            1,
            vec![sender_local_module(
                "messages".into(),
                vec![],
                vec!["messages.send".into()],
            )],
        );
        harness.register_access_catalog(&session, &local);
        let expected = format!("fed-{label}:{}", harness.peer_public.fingerprint());
        let share = share_bind_identity(&session.peer, Arc::clone(&harness.admission))();
        assert_eq!(share.harness, expected);
        assert_eq!(
            share.build_class, None,
            "a share bind never stamps a release claim"
        );
        assert_eq!(
            share.session,
            format!(
                "{}{}",
                session.peer.bind_identity.session,
                crate::subscription::SHARE_ROUTE_SESSION_SUFFIX
            ),
            "a share call runs on its own route, apart from the app session's"
        );
        assert_eq!(
            watch_bind_identity(
                &session.peer,
                Arc::clone(&harness.admission),
                Arc::new(ReleaseProof::new(false))
            )()
            .harness,
            expected
        );
        let mut phone = Phone::open_with_claims(
            &context,
            &harness.phone_keypair,
            false,
            Some("share"),
            &claims,
        )
        .await;
        phone.ready().await;
        let frame = phone
            .call(
                &share_id(dispatch.dispatched_calls() as u64 + 1),
                "messages.send",
            )
            .await;
        assert!(
            matches!(
                frame.header,
                FedHeader::ShareResult {
                    kind: ShareResultKind::Response,
                    ..
                }
            ),
            "{frame:?}"
        );
        let bound = dispatch.dispatched_identities().last().unwrap().clone();
        assert_eq!(bound.harness, expected);
        assert_eq!(
            bound.build_class, None,
            "a share bind never stamps a release claim"
        );
        assert_eq!(bound.session, share.session);
        phone
            .send(&fed_core::session::bye_header(BYE_SHARE_DONE, "done"), &[])
            .await;
    }
    drop(session);
    harness.cleanup();
}

#[test]
fn share_capacity_preserves_app_slot_and_counts_live_permits_not_rows() {
    let one = ExecutionBudget::new(1);
    assert!(
        one.try_acquire_share().is_none(),
        "budget one belongs to the app"
    );
    assert!(one.try_acquire().is_some());
    let budget = ExecutionBudget::new(8);
    let a = budget.try_acquire_share().unwrap();
    let b = budget.try_acquire_share().unwrap();
    assert!(
        budget.try_acquire_share().is_none(),
        "two live shares is the sublimit"
    );
    drop(a);
    assert!(budget.try_acquire_share().is_some());
    budget.resize(1);
    assert!(budget.try_acquire_share().is_none());
    drop(b);
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn consumed_share_is_refused_not_exposed_before_dispatch() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    harness
        .admission
        .publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
    let (context, session, _events, dispatch) = context(&mut harness);
    let mut phone = Phone::open(&context, &harness.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    phone
        .send(
            &share_call_header(&share_id(1), "claustrum").unwrap(),
            br#"{"method":"credential.public_key","params":{}}"#,
        )
        .await;
    error(&phone.next().await, "fed_not_exposed", true);
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn consumed_operations_recheck_current_class_at_final_start_and_share_dispatch() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let (context, session, _events, dispatch) = context(&mut harness);
    let exposure = ExposeEntry::Operation {
        module: "claustrum".into(),
        operation: "credential.public_key".into(),
    };
    let phone_only = ExposeEntry::Operation {
        module: "claustrum".into(),
        operation: "secret.deposit".into(),
    };
    harness.admission.lock_state().static_expose =
        vec![exposure.clone(), phone_only.clone()].into();
    harness.admission.lock_state().share_operations = vec![exposure, phone_only].into();
    let mut phone = Phone::open(&context, &harness.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "claustrum".into(),
            vec![],
            vec!["credential.public_key".into(), "secret.deposit".into()],
        )],
    );
    harness.register_access_catalog(&session, &local);
    let snapshot = harness.admission.authority_snapshot();
    for (index, class) in [
        Some(DeviceClass::Computer),
        Some(DeviceClass::Phone),
        Some(DeviceClass::Sim),
        Some(DeviceClass::App),
        None,
    ]
    .into_iter()
    .enumerate()
    {
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = class;
        harness.admission.lock_state().roster_entry = Some(entry);
        let current = harness.admission.authority_snapshot();
        assert_eq!(current.authority_generation, snapshot.authority_generation);
        assert_eq!(
            current.capability_generation,
            snapshot.capability_generation
        );
        assert_eq!(
            harness
                .admission
                .final_start(
                    &session.peer,
                    CallSurfaceKind::Management,
                    "claustrum",
                    "credential.public_key",
                    &snapshot,
                )
                .is_some(),
            class == Some(DeviceClass::Computer),
        );
        assert_eq!(
            harness
                .admission
                .final_start(
                    &session.peer,
                    CallSurfaceKind::Management,
                    "claustrum",
                    "secret.deposit",
                    &snapshot,
                )
                .is_some(),
            matches!(class, Some(DeviceClass::Phone | DeviceClass::App)),
        );
        assert!(
            matches!(
                harness.admission.share_authorize(
                    &session.peer,
                    "claustrum",
                    "secret.deposit",
                    &Default::default(),
                    None
                ),
                Err("fed_not_exposed")
            ),
            "vault operations cannot be shared by {class:?}"
        );
        phone
            .send(
                &share_call_header(&share_id(index as u64 + 1), "claustrum").unwrap(),
                br#"{"method":"credential.public_key","params":{}}"#,
            )
            .await;
        let result = phone.next().await;
        if class == Some(DeviceClass::Computer) {
            assert!(
                matches!(
                    result.header,
                    FedHeader::ShareResult {
                        kind: ShareResultKind::Response,
                        ..
                    }
                ),
                "{result:?}"
            );
        } else {
            error(&result, "fed_not_exposed", true);
        }
        let mut last_sent = None;
        session.send_snapshot(&local, &mut last_sent).await;
        let (_, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        let modules = modules_without_own_declared(&body);
        let modules = modules.as_array().unwrap();
        if matches!(
            class,
            Some(DeviceClass::Computer | DeviceClass::Phone | DeviceClass::App)
        ) {
            assert_eq!(modules[0]["module_id"], "claustrum");
            let operations = modules[0]["management"]["operations"].as_array().unwrap();
            assert_eq!(operations.len(), 1);
            assert_eq!(
                operations[0]["name"],
                if class == Some(DeviceClass::Computer) {
                    "credential.public_key"
                } else {
                    "secret.deposit"
                }
            );
            if class == Some(DeviceClass::App) {
                assert_eq!(modules.len(), 2);
                assert_eq!(modules[1]["module_id"], "callosum");
                assert_eq!(
                    modules[1]["management"]["operations"],
                    serde_json::json!([
                        {"name": crate::consent_key::STATUS_OPERATION, "kind": "query"},
                        {"name": crate::consent_key::REMOVE_OPERATION, "kind": "mutate"},
                        {"name": crate::consent_key::STANDING_OPERATION, "kind": "query"},
                        {"name": crate::tap_key::REGISTER, "kind": "mutate"},
                        {"name": crate::tap_key::STATUS, "kind": "query"},
                    ])
                );
            }
        } else {
            assert!(modules.is_empty());
        }
    }
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::App);
    harness.admission.lock_state().roster_entry = Some(entry);
    phone
        .send(
            &share_call_header(&share_id(6), "claustrum").unwrap(),
            br#"{"method":"secret.deposit","params":{}}"#,
        )
        .await;
    error(&phone.next().await, "fed_not_exposed", true);
    assert_eq!(dispatch.dispatched_calls(), 1);
    assert!(dispatch.dispatched_identities()[0]
        .harness
        .starts_with("fed-computer:"));
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn share_coexists_with_ordinary_subscription_without_admission_or_health_changes() {
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let (session, _events, _dispatch, routes) = watch_session(&mut harness);
    open_watch(&mut harness, &session, 1).await;
    let context = SessionPreparation {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        admission: Arc::clone(&harness.admission),
        execution_budget: Arc::clone(&session.link.execution_budget),
        share_slot: Arc::clone(&session.link.share_slot),
        before_hello: Arc::new(StdMutex::new(None)),
    };
    let before = harness.admission.authority_snapshot();
    let capacity = context.execution_budget.available_permits();
    let mut phone = Phone::open(&context, &harness.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    assert_eq!(
        harness.admission.authority_snapshot(),
        before,
        "share hello must not bind or resize ordinary admission"
    );
    assert_eq!(context.execution_budget.available_permits(), capacity);
    assert!(
        !harness.handle.is_closed(),
        "ordinary tunnel must survive share hello"
    );
    assert_eq!(
        harness
            .health
            .serving_subscriptions()
            .live(&harness.peer_fp),
        1
    );
    assert!(!routes.watch(0).unsubscribed());
    phone
        .send(&fed_core::session::bye_header(BYE_SHARE_DONE, "done"), &[])
        .await;
    tokio::task::yield_now().await;
    assert!(!harness.handle.is_closed());
    assert_eq!(harness.admission.authority_snapshot(), before);
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn share_replacement_keeps_old_admitted_call_running_and_replays_its_record() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let gate = dispatch.gate_dispatches();
    let mut old = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    old.ready().await;
    let id = share_id(1);
    old.send(
        &share_call_header(&id, "messages").unwrap(),
        br#"{"method":"messages.send","params":{}}"#,
    )
    .await;
    dispatched(&dispatch, 1).await;
    let mut newer = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    newer.ready().await;
    assert!(
        matches!(old.next().await.header, FedHeader::Bye { code, .. } if code == BYE_SHARE_REPLACED)
    );
    let in_progress = newer.call(&id, "messages.send").await;
    assert!(matches!(
        in_progress.header,
        FedHeader::ShareResult {
            kind: ShareResultKind::InProgress,
            ..
        }
    ));
    gate.add_permits(1);
    timeout(Duration::from_secs(10), async {
        while h.health.serving_drain().ledgered_in_flight() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(newer.call(&id, "messages.send").await.body, b"answer");
    assert_eq!(
        dispatch.dispatched_calls(),
        1,
        "resend must not dispatch again"
    );
    assert!(!h.handle.is_closed());
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_exposure_checks_body_method_and_share_profile_then_fences_again() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    error(
        &phone.call(&share_id(1), "unlisted").await,
        "fed_not_exposed",
        true,
    );
    h.admission.lock_state().share_operations = Arc::from([]);
    error(
        &phone.call(&share_id(2), "messages.send").await,
        "fed_not_exposed",
        true,
    );
    assert_eq!(
        dispatch.dispatched_calls(),
        0,
        "a sim-like profile has no share privilege"
    );
    h.admission.lock_state().share_operations = vec![operation("messages.send")].into();
    h.admission.lock_state().static_expose = vec![operation("messages.other")].into();
    error(
        &phone.call(&share_id(30), "messages.send").await,
        "fed_not_exposed",
        true,
    );
    h.admission.lock_state().static_expose = vec![operation("messages.send")].into();
    assert!(h
        .admission
        .set_org_grant_exposure(Some(Vec::new()), crate::store::ExposureProvenance::OrgGrant));
    error(
        &phone.call(&share_id(31), "messages.send").await,
        "fed_unknown_module",
        true,
    );
    assert!(h
        .admission
        .set_org_grant_exposure(None, crate::store::ExposureProvenance::Local));
    h.admission.lock_state().static_expose = vec![operation(crate::IDENTITY_READ_OPERATION)].into();
    h.admission.lock_state().share_operations =
        vec![operation(crate::IDENTITY_READ_OPERATION)].into();
    error(
        &phone
            .call(&share_id(32), crate::IDENTITY_READ_OPERATION)
            .await,
        "fed_not_exposed",
        true,
    );
    {
        use crate::computer_update::{ACCEPT, START, WITHDRAW};
        use crate::restore_status::{READ, TODO_SET, WATCH};
        let control = "callosum.share_probe";
        let blocked = [
            READ,
            WATCH,
            TODO_SET,
            ACCEPT,
            START,
            WITHDRAW,
            "callosum.computer_page_read",
            "callosum.computer_page_watch",
            "callosum.phone_rename",
            "callosum.phone_introduce",
            "callosum.phone_unpair",
            "callosum.phone_leave",
        ];
        let entries: Arc<[ExposeEntry]> = [control]
            .into_iter()
            .chain(blocked)
            .map(|name| ExposeEntry::Operation {
                module: "callosum".into(),
                operation: name.into(),
            })
            .collect::<Vec<_>>()
            .into();
        {
            let mut state = h.admission.lock_state();
            state.static_expose = entries.clone();
            state.share_operations = entries;
        }
        let check = |method| {
            h.admission.share_authorize(
                &session.peer,
                "callosum",
                method,
                &Default::default(),
                None,
            )
        };
        assert!(
            check(control).is_ok(),
            "the configured share list otherwise grants the call"
        );
        for method in blocked {
            assert!(
                matches!(check(method), Err("fed_not_exposed")),
                "{method} must not go through a share connection"
            );
        }
        for (seq, body) in [
            (
                33,
                &br#"{"method":"callosum.phone_rename","params":{"name":"Lab"}}"#[..],
            ),
            (
                34,
                &br#"{"method":"callosum.phone_rename","params":[]}"#[..],
            ),
        ] {
            phone
                .send(
                    &share_call_header(&share_id(seq), "callosum").unwrap(),
                    body,
                )
                .await;
            error(&phone.next().await, "fed_not_exposed", true);
        }
    }
    h.admission.lock_state().static_expose = vec![operation("messages.send")].into();
    h.admission.lock_state().share_operations = vec![operation("messages.send")].into();
    let (entered, reached) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    *h.admission.before_final_start.lock().unwrap() = Some((entered, wait));
    phone
        .send(
            &share_call_header(&share_id(3), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    reached.await.unwrap();
    h.admission.lock_state().share_generation += 1;
    release.send(()).unwrap();
    error(&phone.next().await, "fed_not_ready", true);
    assert_eq!(
        dispatch.dispatched_calls(),
        0,
        "final dispatch fence must reject captured authority"
    );
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_serving_cannot_use_the_phone_management_catalog_calls_or_subscriptions() {
    let operations = [
        "callosum.computer_page_read",
        "callosum.computer_page_watch",
        "callosum.phone_rename",
        "callosum.phone_introduce",
        "callosum.phone_unpair",
        "callosum.phone_leave",
    ];
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let expose: Arc<[_]> = operations
        .map(|name| ExposeEntry::Operation {
            module: "callosum".into(),
            operation: name.into(),
        })
        .into();
    {
        let mut state = h.admission.lock_state();
        state.static_expose = expose.clone();
        state.share_operations = expose;
    }
    let catalog = sender_local_catalog(
        2,
        vec![sender_local_module(
            "callosum".into(),
            Vec::new(),
            operations.map(str::to_owned).to_vec(),
        )],
    );
    context
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(catalog))));

    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    // The local catalog names all six methods, but share readiness and the
    // results below must arrive with no catalog frames of their own.
    for (i, method) in operations.into_iter().enumerate() {
        let params = if i % 2 == 0 {
            serde_json::json!([])
        } else {
            serde_json::json!({})
        };
        let body = serde_json::json!({"method": method, "params": params});
        phone
            .send(
                &share_call_header(&share_id(i as u64 + 1), "callosum").unwrap(),
                body.to_string().as_bytes(),
            )
            .await;
        error(&phone.next().await, "fed_not_exposed", true);
    }
    drop(phone);

    for op in operations {
        let mut phone = Phone::open_with_features(
            &context,
            &h.phone_keypair,
            false,
            Some("share"),
            &HelloAnnouncement::default(),
            &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1],
        )
        .await;
        phone.ready().await;
        let header = fed_core::frame::subscription_header(&FedHeader::Subscribe {
            id: 1,
            module: "callosum".into(),
            op: op.into(),
        })
        .unwrap();
        // Share has no subscription protocol, even if the client announces
        // support. An ordinary subscription frame closes the connection.
        phone.send(&header, b"{}").await;
        let closed = phone.next().await;
        assert!(
            matches!(&closed.header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation"),
            "{op}: {closed:?}"
        );
    }
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_calls_retry_until_device_access_choices_load() {
    let mut harness = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut harness);
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::App);
    let entry = harness.commit_access_fixture_roster(entry);
    harness.admission.lock_state().roster_entry = Some(entry);
    let pairing = harness
        .store
        .device_access_choices(harness.peer_public)
        .unwrap()
        .unwrap()
        .pairing_id;
    let db = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    db.execute(
        "INSERT INTO device_access_choices (peer_pubkey_hex, pairing_id, position, choice) VALUES (?1, ?2, 1, 'null')",
        rusqlite::params![harness.peer_public.to_hex(), pairing],
    ).unwrap();
    let local = sender_local_catalog(
        2,
        vec![sender_local_module(
            "messages".into(),
            vec![],
            vec!["messages.send".into()],
        )],
    );
    super::super::catalog::publish_catalog_if_changed(&context.shared, local.clone())
        .await
        .unwrap();
    assert!(context
        .shared
        .sharing
        .register(&harness.store, harness.peer_public, &harness.admission)
        .is_err());
    assert!(context.shared.sharing.needs_access_retry());

    let mut phone = Phone::open(&context, &harness.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    error(
        &phone.call(&share_id(1), "messages.send").await,
        "fed_not_ready",
        true,
    );
    assert_eq!(dispatch.dispatched_calls(), 0);

    db.execute(
        "DELETE FROM device_access_choices WHERE peer_pubkey_hex = ?1",
        [harness.peer_public.to_hex()],
    )
    .unwrap();
    drop(db);
    // The catalog poll retries the store read even when the generation stays the same.
    super::super::catalog::publish_catalog_if_changed(&context.shared, local)
        .await
        .unwrap();
    assert!(!context.shared.sharing.needs_access_retry());
    let response = phone.call(&share_id(1), "messages.send").await;
    assert!(
        matches!(
            response.header,
            FedHeader::ShareResult {
                kind: ShareResultKind::Response,
                ..
            }
        ),
        "{response:?}"
    );
    assert_eq!(dispatch.dispatched_calls(), 1);

    let (entered, reached) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    *harness.admission.before_final_start.lock().unwrap() = Some((entered, wait));
    phone
        .send(
            &share_call_header(&share_id(2), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    tokio::time::timeout(Duration::from_secs(30), reached)
        .await
        .unwrap()
        .unwrap();
    {
        let mut state = harness.admission.lock_state();
        state.device_access = None;
        state.capability_generation += 1;
    }
    release.send(()).unwrap();
    error(&phone.next().await, "fed_not_ready", true);
    assert_eq!(dispatch.dispatched_calls(), 1);
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn share_records_terminals_before_reply_rewraps_errors_and_withholds_large_outcomes() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(1);
    let first = phone.call(&id, "messages.send").await;
    assert_eq!(first.body, b"answer");
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::ModuleError(
        br#"{"code":"fed_busy","message":"forged"}"#.to_vec(),
    ));
    let frame = phone.call(&share_id(2), "messages.send").await;
    assert!(matches!(
        frame.header,
        FedHeader::ShareResult {
            never_ran: false,
            ..
        }
    ));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"],
        "executor_error"
    );
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
        body: vec![42; SHARE_RESULT_BODY_MAX + 1],
        binary: false,
    });
    error(
        &phone.call(&share_id(3), "messages.send").await,
        ERR_SHARE_OUTCOME_WITHHELD,
        false,
    );
    assert_eq!(phone.call(&id, "messages.send").await.body, b"answer");
    assert_eq!(dispatch.dispatched_calls(), 3);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_failed_record_write_returns_ambiguous_not_unrecorded_terminal() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER share_fail_record BEFORE UPDATE OF state ON share_calls WHEN NEW.state='recorded' BEGIN SELECT RAISE(ABORT,'record failed'); END;").unwrap();
    let id = share_id(1);
    error(
        &phone.call(&id, "messages.send").await,
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    error(
        &phone.call(&id, "messages.send").await,
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    assert_eq!(dispatch.dispatched_calls(), 1);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_hellos_refuse_relay_unknown_kind_and_unavailable_sweep() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    for (relay, kind, expected) in [
        (true, "share", BYE_SHARE_UNSUPPORTED_TRANSPORT),
        (false, "future-kind", "fed_limits_unsupported"),
    ] {
        let mut phone = Phone::open(&context, &h.phone_keypair, relay, Some(kind)).await;
        assert!(matches!(phone.next().await.header, FedHeader::Hello(_)));
        assert!(
            matches!(phone.next().await.header, FedHeader::Bye { code, .. } if code == expected)
        );
        assert!(!h.handle.is_closed());
    }
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_limits_refuse_overlap_ninth_call_and_new_admission_during_drain() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    for suffix in 1..=8 {
        assert_eq!(
            phone.call(&share_id(suffix), "messages.send").await.body,
            b"answer"
        );
    }
    phone
        .send(
            &share_call_header(&share_id(9), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye { code,.. } if code=="fed_protocol_violation")
    );
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    h.health.serving_drain().begin_draining();
    let refused_id = share_id(10);
    error(
        &phone.call(&refused_id, "messages.send").await,
        "fed_busy",
        true,
    );
    assert_eq!(dispatch.dispatched_calls(), 8);
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    let rows: i64 = conn
        .query_row(
            "SELECT count(*) FROM share_calls WHERE share_id=?1",
            [refused_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0, "drain must fence before admission creates a row");
    drop(session);
    h.cleanup();
}

/// Only the ordinary session of a phone names its version. The same phone's
/// share session stores nothing, whatever its hello says.
#[tokio::test]
async fn a_share_session_stores_no_app_version() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    let mut entry = h.admission.roster_entry().unwrap();
    entry.device_class = Some(DeviceClass::Phone);
    h.commit_access_fixture_roster(entry);
    let key = h.phone_keypair.public();
    let store = Arc::clone(&context.shared.store);
    let counter = store.roster_ceremony_counter(key).unwrap().unwrap();
    let named = fed_core::app_version::AppVersion::new("1.1", "553").unwrap();
    assert!(store.record_app_version(key, counter, &named, 1).unwrap());
    let mut phone = Phone::open_with_stream(
        &context,
        &h.phone_keypair,
        false,
        Some("share"),
        &HelloAnnouncement::default(),
        &[FEATURE_MGMT_V1],
        |stream, hello| {
            hello.app_version = Some(fed_core::app_version::AppVersion::new("1.2", "600").unwrap());
            Box::new(stream)
        },
    )
    .await;
    phone.ready().await;
    let devices = store.devices_metadata_many(&[key], key).unwrap().devices;
    let seen = devices[0].app_version.as_ref().unwrap();
    assert_eq!((seen.build.as_str(), seen.seen_ms), ("553", 1));
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_unavailable_boot_sweep_omits_feature_and_refuses_hello() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    h.store.set_share_ready_for_test(false);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    let FedHeader::Hello(hello) = phone.next().await.header else {
        panic!("hello first")
    };
    assert!(!hello
        .features
        .iter()
        .any(|f| f == fed_core::session::FEATURE_SHARE_V1));
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye { code,.. } if code==BYE_SHARE_UNAVAILABLE)
    );
    h.store.share_boot_sweep().unwrap();
    let mut retry = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    retry.ready().await;
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_admission_store_error_never_dispatches_and_closes_unknown() {
    for sql in [
        "ALTER TABLE fed_identity RENAME TO broken_identity",
        "ALTER TABLE share_calls RENAME TO broken_share_calls",
        "ALTER TABLE share_prune_boundary RENAME TO broken_boundary",
        "CREATE TRIGGER share_fail_insert BEFORE INSERT ON share_calls BEGIN SELECT RAISE(ABORT,'insert failed'); END;",
        "CREATE TRIGGER share_fail_audit BEFORE INSERT ON fed_audit BEGIN SELECT RAISE(ABORT,'audit failed'); END;",
    ] {
        let mut h = Harness::new(&[]).await;
        let (context, session, _events, dispatch) = context(&mut h);
        let mut phone = Phone::open(&context,&h.phone_keypair,false,Some("share")).await; phone.ready().await;
        let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap(); conn.execute_batch(sql).unwrap();
        phone.send(&share_call_header(&share_id(1),"messages").unwrap(),br#"{"method":"messages.send","params":{}}"#).await;
        assert!(matches!(phone.next().await.header,FedHeader::Bye { .. }),"store failure must close with unknown outcome");
        assert_eq!(dispatch.dispatched_calls(),0,"{sql}");
        assert_eq!(h.health.serving_drain().ledgered_in_flight(),0);
        drop(session); h.cleanup();
    }
}

#[tokio::test(start_paused = true)]
async fn share_dispatch_bound_marks_ambiguous_and_releases_permit_and_drain_once() {
    // A blocking SQLite completion must not let the paused clock auto-advance
    // through peer staleness while this test waits for the recorded terminal.
    let clock_guard = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let _gate = dispatch.gate_dispatches();
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(1);
    phone
        .send(
            &share_call_header(&id, "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    dispatched(&dispatch, 1).await;
    assert_eq!(h.health.serving_drain().ledgered_in_flight(), 1);
    // The store's real monotonic clock keeps moving while Tokio is paused.
    let bound = tokio::time::Instant::from_std(
        std::time::Instant::now() + SHARE_DISPATCH_BOUND + Duration::from_secs(1),
    );
    tokio::time::advance(bound.saturating_duration_since(tokio::time::Instant::now())).await;
    let terminal = {
        let pending = phone.next();
        tokio::pin!(pending);
        let wall_bound = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            tokio::select! {
                reply = &mut pending => break reply,
                () = tokio::task::yield_now() => {
                    assert!(std::time::Instant::now() < wall_bound, "dispatch bound must produce a recorded terminal");
                }
            }
        }
    };
    error(&terminal, ERR_DISPATCH_AMBIGUOUS, false);
    error(
        &phone.call(&id, "messages.send").await,
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    assert_eq!(dispatch.dispatched_calls(), 1);
    assert_eq!(
        dispatch.cancel_calls(),
        1,
        "dispatch bound must send loopback CANCEL"
    );
    assert_eq!(h.health.serving_drain().ledgered_in_flight(), 0);
    assert_eq!(
        context.execution_budget.available_permits(),
        DEFAULT_MAX_IN_FLIGHT as usize
    );
    clock_guard.abort();
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_overlapping_calls_are_a_violation_without_a_second_dispatch() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let gate = dispatch.gate_dispatches();
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    phone
        .send(
            &share_call_header(&share_id(1), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    dispatched(&dispatch, 1).await;
    phone
        .send(
            &share_call_header(&share_id(2), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye { code,.. } if code=="fed_protocol_violation")
    );
    assert_eq!(dispatch.dispatched_calls(), 1);
    gate.add_permits(1);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_lifetime_expires_without_closing_the_app_and_epoch_change_closes_share() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    // Pause only the lifetime observation, not the blocking store/session setup.
    // Auto-advance still runs each heartbeat before the share's expiry deadline.
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    loop {
        tokio::select! {
            result=phone.next() => {
                assert!(matches!(result.header,FedHeader::Bye { code,.. } if code==BYE_SHARE_EXPIRED));
                break;
            }
            _=tokio::time::sleep(Duration::from_secs(1)) => {
                assert!(started.elapsed()<Duration::from_secs(70),"share lifetime must terminate");
                phone.send(&fed_core::session::keepalive_header(None),&[]).await;
                send_peer_wire_frame(&mut h,fed_core::session::keepalive_header(None),&[]).await;
            }
        }
    }
    assert!(started.elapsed() >= SHARE_LIFETIME - Duration::from_secs(1));
    assert!(!h.handle.is_closed());
    tokio::time::resume();
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute(
        "UPDATE fed_identity SET ledger_epoch=?1",
        [uuid::Uuid::new_v4().to_string()],
    )
    .unwrap();
    assert!(matches!(phone.next().await.header, FedHeader::Bye { .. }));
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_replacement_does_not_wait_for_a_stalled_epoch_read() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;

    let (entered, reading) = oneshot::channel();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let mut entered = Some(entered);
    h.store
        .observe_sql_for_test(move |context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Read {
                    table_name: "fed_identity",
                    column_name: "ledger_epoch",
                }
            ) {
                if let Some(entered) = entered.take() {
                    let _ = entered.send(());
                    let _ = held.recv();
                }
            }
            Authorization::Allow
        })
        .unwrap();
    timeout(Duration::from_secs(30), reading)
        .await
        .expect("the periodic epoch read must reach the store")
        .unwrap();

    context.share_slot.close(BYE_SHARE_REPLACED);
    assert!(
        matches!(phone.next().await.header, FedHeader::Bye { code, .. } if code == BYE_SHARE_REPLACED)
    );
    release.send(()).unwrap();
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_route_refusal_readmits_without_duplicate_and_bad_call_never_proves_nonexecution() {
    let mut h = Harness::new(&[]).await;
    h.admission
        .publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(1);
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::NotDispatched(
        "route refused".into(),
        None,
    ));
    error(
        &phone.call(&id, "messages.send").await,
        "fed_target_unavailable",
        true,
    );
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
        body: b"true outcome".to_vec(),
        binary: false,
    });
    assert_eq!(phone.call(&id, "messages.send").await.body, b"true outcome");
    for id in [&id, &share_id(2)] {
        phone
            .send(
                &share_call_header(id, "messages").unwrap(),
                br#"{"params":{}}"#,
            )
            .await;
        error(&phone.next().await, ERR_BAD_CALL, false);
    }
    assert_eq!(dispatch.dispatched_calls(), 2);
    let identities = dispatch.dispatched_identities();
    assert_eq!(
        identities[0], identities[1],
        "share attempts use the ordinary peer's stamped harness"
    );
    assert_eq!(identities[0].harness, format!("fed-unknown:{}", h.peer_fp));
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    let rows=conn.prepare("SELECT incarnation,seq,decision FROM fed_audit WHERE decision IN ('allowed','settled') ORDER BY row_id").unwrap()
        .query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?))).unwrap()
        .collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert_eq!(
        rows,
        vec![
            (id.clone(), 1, "allowed".into()),
            (id.clone(), 1, "settled".into()),
            (id.clone(), 2, "allowed".into()),
            (id, 2, "settled".into())
        ]
    );
    let refused: i64 = conn
        .query_row(
            "SELECT count(*) FROM fed_audit WHERE decision='refused'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        refused, 2,
        "bad management bodies are audited as refusals without claiming never_ran"
    );
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn refusal_diagnostics_for_share_admission_and_malformed_calls() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context_for_module(&mut h, "occipital");
    let exposure = ExposeEntry::Operation {
        module: "occipital".into(),
        operation: "upload.begin".into(),
    };
    {
        let mut state = h.admission.lock_state();
        state.static_expose = vec![exposure.clone()].into();
        state.share_operations = vec![exposure].into();
    }
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    h.health.serving_drain().begin_draining();
    let mark = crate::rdv_control::install_test_logger();
    let peer_fp = session.peer.public_key.fingerprint();
    let name = fed_core::pairing::display_safe(&session.peer.name);
    let busy = share_id(1);
    let malformed = share_id(2);
    let cases: [(&str, &[u8], &str, &str, bool); 2] = [
        (
            &busy,
            br#"{"method":"upload.begin","params":{"marker":"private"}}"#,
            "upload.begin",
            "fed_busy",
            true,
        ),
        (
            &malformed,
            br#"{"params":{"marker":"private"}}"#,
            "",
            ERR_BAD_CALL,
            false,
        ),
    ];
    for (id, body, _, code, never_ran) in cases {
        phone
            .send(&share_call_header(id, "occipital").unwrap(), body)
            .await;
        error(&phone.next().await, code, never_ran);
    }
    let rows = crate::store::audit_cli_rows(&h.root.join("store.db")).unwrap();
    assert_eq!(rows.len(), cases.len());
    for (row, (id, _, op, code, _)) in rows.iter().zip(cases) {
        assert_eq!(row.peer_fingerprint, peer_fp);
        assert_eq!(row.incarnation, id);
        assert_eq!(row.module, "occipital");
        assert_eq!(row.tool, op);
        assert_eq!(row.decision, "refused");
        assert_eq!(row.outcome.as_deref(), Some("error"));
        assert_eq!(row.detail, Some(format!(r#"{{"code":"{code}"}}"#)));
    }
    let lines: Vec<_> = crate::rdv_control::test_records_since(mark)
        .into_iter()
        .filter(|line| line.target == "runtime" && line.message.contains(&peer_fp))
        .map(|line| {
            assert_eq!(line.level, tracing::Level::INFO);
            line.message
        })
        .collect();
    assert_eq!(
        lines,
        cases.map(|(_, _, op, code, _)| format!(
            "refused a share call from a peer peer_id={peer_fp} name={name} module_name=occipital operation={} code={code}",
            if op.is_empty() { "\"\"" } else { op }
        ))
    );
    assert_eq!(dispatch.dispatched_calls(), 0);
    assert_eq!(
        h.store.verify_audit_chain().unwrap(),
        crate::store::AuditChainState::Intact
    );
    drop(session);
    h.cleanup();
}

#[tokio::test(start_paused = true)]
async fn share_failed_boot_sweep_retries_after_sixty_seconds_before_advertising() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    h.store.set_share_ready_for_test(false);
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute_batch("INSERT INTO share_calls(peer_fp,share_id,uuid_ms,digest,epoch,state,attempt,owner,created_ms) VALUES ('phone','dummy',0,x'00','epoch','running',1,'dead',0); CREATE TRIGGER fail_boot_sweep BEFORE UPDATE ON share_calls BEGIN SELECT RAISE(ABORT,'sweep unavailable'); END;").unwrap();
    let initial = h.store.share_sweeps_completed_for_test();
    let task = tokio::spawn(share_serving::maintenance(Arc::clone(&context.shared)));
    async fn wait_sweeps(store: &FedStore, expected: u64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while store.share_sweeps_completed_for_test() < expected {
            assert!(
                std::time::Instant::now() < deadline,
                "boot sweep retry did not run"
            );
            tokio::task::yield_now().await;
        }
    }
    wait_sweeps(&h.store, initial + 1).await;
    assert!(!h.store.share_ready());
    conn.execute_batch("DROP TRIGGER fail_boot_sweep").unwrap();
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        h.store.share_sweeps_completed_for_test(),
        initial + 1,
        "do not spin on a failed sweep"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_sweeps(&h.store, initial + 2).await;
    assert!(
        h.store.share_ready(),
        "successful retry enables later hello advertisement"
    );
    context.shared.shutdown.cancel();
    task.await.unwrap();
    drop(session);
    h.cleanup();
}

fn stored_share(root: &Path, id: &str) -> (String, Option<Vec<u8>>) {
    rusqlite::Connection::open(root.join("store.db"))
        .unwrap()
        .query_row(
            "SELECT state,outcome_body FROM share_calls WHERE share_id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

async fn recorded_share(root: &Path, id: &str) {
    timeout(Duration::from_secs(10), async {
        loop {
            if stored_share(root, id).0 == "recorded" {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("admitted share must settle after its connection closes");
    assert_eq!(stored_share(root, id).1.as_deref(), Some(&b"answer"[..]));
}

#[test]
fn audit_share_admission_deadlocks_against_accept_routing() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let wedged = rt.block_on(async {
        let mut h = Harness::new(&[]).await;
        let (context, session, events, dispatch) = context(&mut h);
        let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
        phone.ready().await;
        let router = AcceptRouter::new_with_roster(
            Arc::clone(&context.shared.store),
            RosterAuthority::new(),
            Some(Arc::clone(&context.admission.local_membership)),
        );
        let key = DeviceKeypair::generate().unwrap();
        let (tx, mut rx) = mpsc::channel(2);
        router.register(key.public(), tx);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        *router.inner.before_route_store.lock().unwrap() = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(1500));
        }));
        let work = tokio::spawn(async move {
            accept_router_admits(&router, &mut rx, &key, Duration::from_millis(200)).await
        });
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();
        phone
            .send(
                &share_call_header(&share_id(91), "messages").unwrap(),
                br#"{"method":"messages.send","params":{}}"#,
            )
            .await;
        let routed = timeout(Duration::from_secs(20), work).await.is_ok();
        let store = Arc::clone(&context.shared.store);
        let epoch = store.ledger_epoch().to_string();
        let store_alive = timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || store.share_epoch_matches(&epoch)),
        )
        .await
        .is_ok();
        let wedged = !(routed && store_alive);
        if wedged {
            std::mem::forget((h, context, session, events, dispatch, phone));
        }
        wedged
    });
    // A regression must fail instead of hanging while dropping deadlocked blocking threads.
    if wedged {
        std::mem::forget(rt);
    }
    assert!(!wedged, "share admission (store connection -> admission barrier) deadlocked with AcceptRouter::route_checked (admission barrier -> store connection)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_app_dormant_partition_must_not_close_share_session() {
    let RelayManagerFixture {
        root,
        shared: _shared,
        mut manager,
        peer_key,
        ..
    } = dormant_relay_test_manager("audit-share-dormant");
    let context = manager.preparation_context();
    context
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(LocalCatalog {
            outbound_projection_revision: None,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            generation: 1,
            modules: Vec::new(),
        }))));
    let mut phone = Phone::open(&context, &peer_key, false, Some("share")).await;
    phone.ready().await;
    manager
        .partition_dormant("dormant reconnect grace elapsed")
        .await;
    let next = timeout(Duration::from_secs(2), phone.next()).await;
    let _ = std::fs::remove_dir_all(root);
    assert!(
        next.is_err(),
        "the app session's dormant partition closed the share session: {:?}",
        next.map(|frame| frame.header)
    );
}

fn org_share_entry() -> RosterEntry {
    let mut entry = RosterEntry::local(LocalTrust::Verified, 0);
    entry.provenance = Provenance::OrgGrant(crate::roster::OrgMembership::Member);
    entry.org = Some("org-n1".into());
    entry.account = Some("account-n1".into());
    entry.membership_epoch = Some(1);
    entry.grant_ref = Some("grant-n1".into());
    entry.session_assertion_anchor_ms = Some(unix_now_ms());
    entry
}

#[tokio::test]
async fn audit_org_grant_peer_share_bypasses_org_transport_gate() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    assert!(context.admission.publish_roster_entry(org_share_entry()));
    assert!(!context.admission.transport_gate_ready());
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    assert!(matches!(phone.next().await.header, FedHeader::Hello(_)));
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye {code,..} if code==BYE_SHARE_UNAVAILABLE),
        "org share transport must be refused before ready"
    );
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_org_provenance_and_required_gate_are_independent_refusals() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    for org in [true, false] {
        {
            let mut state = context.admission.lock_state();
            state.roster_entry = Some(if org {
                org_share_entry()
            } else {
                RosterEntry::local(LocalTrust::Verified, 1)
            });
            state.org_transport_gate.set_required(!org);
        }
        let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
        assert!(matches!(phone.next().await.header, FedHeader::Hello(_)));
        assert!(
            matches!(phone.next().await.header,FedHeader::Bye {code,..} if code==BYE_SHARE_UNAVAILABLE)
        );
    }
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_authorize_refuses_org_gate_enabled_after_ready() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    context
        .admission
        .lock_state()
        .org_transport_gate
        .set_required(true);
    error(
        &phone.call(&share_id(93), "messages.send").await,
        "fed_not_exposed",
        true,
    );
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_ambiguous_dispatch_never_readmits_or_claims_never_ran() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Ambiguous(
        "request bytes may have reached module".into(),
    ));
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(94);
    error(
        &phone.call(&id, "messages.send").await,
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    assert_eq!(stored_share(&h.root, &id).0, "ambiguous");
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
        body: b"must not execute".to_vec(),
        binary: false,
    });
    error(
        &phone.call(&id, "messages.send").await,
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    assert_eq!(
        dispatch.dispatched_calls(),
        1,
        "an ambiguous attempt can never dispatch again"
    );
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_unproven_dispatch_failures_are_ambiguous_and_never_rerun() {
    // `Internal` and `Unavailable` carry no whole-call proof that the module
    // never received the call, so neither may record `not_run` or answer
    // `never_ran`; a replay must not dispatch again.
    for (n, outcome) in [
        crate::forwarder::DispatchOutcome::Internal("after route execution".into()),
        crate::forwarder::DispatchOutcome::Unavailable("route lost".into(), None),
    ]
    .into_iter()
    .enumerate()
    {
        let mut h = Harness::new(&[]).await;
        let (context, session, _events, dispatch) = context(&mut h);
        dispatch.set_scripted_outcome(outcome);
        let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
        phone.ready().await;
        let id = share_id(95 + n as u64);
        error(
            &phone.call(&id, "messages.send").await,
            ERR_DISPATCH_AMBIGUOUS,
            false,
        );
        assert_eq!(stored_share(&h.root, &id).0, "ambiguous");
        dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
            body: b"answer".to_vec(),
            binary: false,
        });
        error(
            &phone.call(&id, "messages.send").await,
            ERR_DISPATCH_AMBIGUOUS,
            false,
        );
        assert_eq!(dispatch.dispatched_calls(), 1);
        drop(session);
        h.cleanup();
    }
}

#[tokio::test]
async fn share_final_fence_drain_refuses_admitted_work_without_dispatch() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let (entered, reached) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    *h.admission.before_final_start.lock().unwrap() = Some((entered, wait));
    let id = share_id(96);
    phone
        .send(
            &share_call_header(&id, "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    reached.await.unwrap();
    assert_eq!(stored_share(&h.root, &id).0, "running");
    assert_eq!(h.health.serving_drain().ledgered_in_flight(), 1);
    h.health.serving_drain().begin_draining();
    release.send(()).unwrap();
    error(&phone.next().await, "fed_busy", true);
    assert_eq!(stored_share(&h.root, &id).0, "not_run");
    assert_eq!(dispatch.dispatched_calls(), 0);
    assert_eq!(h.health.serving_drain().ledgered_in_flight(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_admission_gauge_is_taken_before_the_drain_latch_read() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let probe = h.health.serving_drain().begin_drain_at_next_latch_read();
    error(
        &phone.call(&share_id(97), "messages.send").await,
        "fed_busy",
        true,
    );
    assert_eq!(
        probe.load(Ordering::SeqCst),
        1,
        "the drain must observe the admission's gauge unit"
    );
    assert_eq!(dispatch.dispatched_calls(), 0);
    assert_eq!(h.health.serving_drain().ledgered_in_flight(), 0);
    drop(session);
    h.cleanup();
}

#[derive(Clone, Copy)]
enum ShareClosePath {
    Tombstone,
    HardRoster,
    Roster,
    UnpairedRoster,
    GoneFromAccount,
    SoftMembership,
    HardMembership,
    Profile,
    UnpairedComputer,
    UnpairedUnknownClass,
    ReplacedProfile,
    Snapshot,
    Shutdown,
    MembershipToken,
    TombstoneToken,
}

async fn share_close_path_settles_admitted_call(path: ShareClosePath, expected: &'static str) {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        peer_key,
        accepted_tx: _accepted,
        control_tx: _control,
    } = dormant_relay_test_manager("share-close-path");
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = match path {
        ShareClosePath::UnpairedComputer => Some(DeviceClass::Computer),
        ShareClosePath::UnpairedUnknownClass => None,
        _ => Some(DeviceClass::Phone),
    };
    let stored = shared
        .store
        .roster_commit(peer_key.public(), entry.clone())
        .unwrap();
    if let Some(class) = entry.device_class {
        crate::store::roster_cli_set_class(
            &root.join("store.db"),
            peer_key.public(),
            stored.roster_version,
            None,
            class.as_str(),
        )
        .unwrap();
    }
    manager
        .runtime
        .admission
        .publish_roster_entry(entry.clone());
    let mut peer = (*manager.runtime.peer).clone();
    peer.expose = vec![operation("messages.send")];
    peer.share_operations = peer.expose.clone();
    manager.runtime.peer = Arc::new(peer);
    manager.runtime.admission.lock_state().static_expose = vec![operation("messages.send")].into();
    manager.runtime.admission.lock_state().share_operations =
        vec![operation("messages.send")].into();
    shared
        .dispatch
        .set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
            body: b"answer".to_vec(),
            binary: false,
        });
    let gate = shared.dispatch.gate_dispatches();
    let context = manager.preparation_context();
    let local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "messages".into(),
            vec![],
            vec!["messages.send".into()],
        )],
    );
    shared.sharing.install_access_catalog(&local);
    shared
        .sharing
        .register(&shared.store, peer_key.public(), &context.admission)
        .unwrap();
    context
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(local))));
    let mut phone = Phone::open_with_library(&context, &peer_key).await;
    assert_eq!(phone.next().await.header, FedHeader::ShareReady);
    let id = share_id(101);
    phone
        .send(
            &share_call_header(&id, "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    dispatched(&shared.dispatch, 1).await;
    assert_eq!(stored_share(&root, &id).0, "running");
    let mut active = None;
    let mut dormant = None;
    match path {
        ShareClosePath::Tombstone => {
            manager
                .apply_control(PeerControl::Tombstone, &mut active, &mut dormant)
                .await
        }
        ShareClosePath::HardRoster => {
            manager.link.admission.close_tombstone_admission();
            manager
                .apply_control(
                    PeerControl::RosterChanged(RosterEntry::local(LocalTrust::Revoked, 2)),
                    &mut active,
                    &mut dormant,
                )
                .await;
        }
        ShareClosePath::Roster => {
            let mut suspended = entry.clone();
            suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
            manager
                .runtime
                .admission
                .publish_roster_downgrade(suspended.clone());
            manager
                .apply_control(
                    PeerControl::RosterChanged(suspended),
                    &mut active,
                    &mut dormant,
                )
                .await
        }
        ShareClosePath::UnpairedRoster | ShareClosePath::GoneFromAccount => {
            let mut removed = entry;
            if matches!(path, ShareClosePath::GoneFromAccount) {
                removed.gone_from_account = true;
                manager
                    .runtime
                    .admission
                    .publish_roster_downgrade(removed.clone());
            } else {
                removed.provenance = Provenance::Local(LocalTrust::Revoked);
                manager
                    .runtime
                    .admission
                    .withdraw_roster_entry(removed.clone());
            }
            manager
                .apply_control(
                    PeerControl::RosterChanged(removed),
                    &mut active,
                    &mut dormant,
                )
                .await;
        }
        ShareClosePath::SoftMembership => {
            manager
                .apply_control(
                    PeerControl::LocalMembershipChanged { hard_fence: false },
                    &mut active,
                    &mut dormant,
                )
                .await
        }
        ShareClosePath::HardMembership => {
            manager
                .apply_control(
                    PeerControl::LocalMembershipChanged { hard_fence: true },
                    &mut active,
                    &mut dormant,
                )
                .await
        }
        ShareClosePath::Profile
        | ShareClosePath::UnpairedComputer
        | ShareClosePath::UnpairedUnknownClass
        | ShareClosePath::ReplacedProfile => {
            manager
                .runtime
                .admission
                .withdraw_profile(!matches!(path, ShareClosePath::ReplacedProfile));
            let (done, closed) = oneshot::channel();
            manager
                .apply_control(
                    PeerControl::ProfileWithdrawn(done),
                    &mut active,
                    &mut dormant,
                )
                .await;
            closed.await.unwrap();
        }
        ShareClosePath::Snapshot => {
            manager.runtime.origin = PeerOrigin::RendezvousDiscovered;
            manager
                .apply_control(PeerControl::SnapshotWithdrawn, &mut active, &mut dormant)
                .await;
        }
        ShareClosePath::Shutdown => {
            // A restart is announced on ordinary sessions only.
            shared
                .health
                .serving_drain()
                .begin_draining_for(&subc_client_rs::RouteCloseReason::Restart);
            manager.close_active_for_shutdown(active, dormant).await
        }
        ShareClosePath::MembershipToken => context.admission.membership_token().cancel(),
        ShareClosePath::TombstoneToken => context.admission.tombstone_token().cancel(),
    }
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye {code,restarting:false,..} if code==expected),
        "share close must carry its specific lifecycle reason, without a restart announcement"
    );
    gate.add_permits(1);
    recorded_share(&root, &id).await;
    assert_eq!(shared.dispatch.dispatched_calls(), 1);
    shared.shutdown.cancel();
    drop(phone);
    drop(context);
    drop(shared);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn share_tombstone_control_closes_with_tombstoned_and_settles() {
    share_close_path_settles_admitted_call(ShareClosePath::Tombstone, RECIPIENT_TOMBSTONED_BYE)
        .await;
}
#[tokio::test]
async fn share_hard_roster_closes_with_tombstoned_and_settles() {
    share_close_path_settles_admitted_call(ShareClosePath::HardRoster, RECIPIENT_TOMBSTONED_BYE)
        .await;
}
#[tokio::test]
async fn share_roster_downgrade_closes_with_suspended_and_settles() {
    share_close_path_settles_admitted_call(ShareClosePath::Roster, FED_SUSPENDED_BYE).await;
    share_close_path_settles_admitted_call(
        ShareClosePath::UnpairedRoster,
        RECIPIENT_TOMBSTONED_BYE,
    )
    .await;
    share_close_path_settles_admitted_call(
        ShareClosePath::GoneFromAccount,
        RECIPIENT_TOMBSTONED_BYE,
    )
    .await;
}
#[tokio::test]
async fn share_soft_membership_closes_with_suspended_and_settles() {
    share_close_path_settles_admitted_call(ShareClosePath::SoftMembership, FED_SUSPENDED_BYE).await;
}
#[tokio::test]
async fn share_hard_membership_closes_with_sender_fence_and_settles() {
    share_close_path_settles_admitted_call(
        ShareClosePath::HardMembership,
        SENDER_MEMBERSHIP_FENCED_BYE,
    )
    .await;
}
#[tokio::test]
async fn share_profile_withdrawal_closes_with_removal_and_settles() {
    for path in [ShareClosePath::Profile, ShareClosePath::UnpairedComputer] {
        share_close_path_settles_admitted_call(path, RECIPIENT_TOMBSTONED_BYE).await;
    }
    for path in [
        ShareClosePath::ReplacedProfile,
        ShareClosePath::UnpairedUnknownClass,
    ] {
        share_close_path_settles_admitted_call(path, SNAPSHOT_ABSENT_BYE).await;
    }
}
#[tokio::test]
async fn share_snapshot_withdrawal_closes_with_removal_and_settles() {
    share_close_path_settles_admitted_call(ShareClosePath::Snapshot, SNAPSHOT_ABSENT_BYE).await;
}
#[tokio::test]
async fn share_shutdown_closes_with_shutdown_and_settles() {
    share_close_path_settles_admitted_call(ShareClosePath::Shutdown, SHUTDOWN_BYE).await;
}
#[tokio::test]
async fn share_membership_token_closes_with_suspended_and_settles() {
    share_close_path_settles_admitted_call(ShareClosePath::MembershipToken, FED_SUSPENDED_BYE)
        .await;
}
#[tokio::test]
async fn share_tombstone_token_closes_with_tombstoned_and_settles() {
    share_close_path_settles_admitted_call(
        ShareClosePath::TombstoneToken,
        RECIPIENT_TOMBSTONED_BYE,
    )
    .await;
}

#[tokio::test]
async fn share_pending_verification_is_refused_even_with_other_gates_open() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    context.admission.lock_state().roster_entry = Some(RosterEntry::local(LocalTrust::Pending, 1));
    assert!(
        context.admission.new_session_allowed(),
        "transport freshness alone is not verification"
    );
    error(
        &phone.call(&share_id(102), "messages.send").await,
        "fed_not_exposed",
        true,
    );
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_ready_rechecks_new_session_authority_after_hello() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let (entered, reached) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    *context.before_hello.lock().unwrap() = Some(TestStageWait {
        entered,
        release: wait,
    });
    let (mut phone, ()) = tokio::join!(
        Phone::open(&context, &h.phone_keypair, false, Some("share")),
        async {
            reached.await.unwrap();
            context.admission.lock_state().exposure_indeterminate = true;
            release.send(()).unwrap();
        }
    );
    assert!(matches!(phone.next().await.header, FedHeader::Hello(_)));
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye {code,..} if code==BYE_SHARE_UNAVAILABLE),
        "new-session refusal must never be followed by share_ready"
    );
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_foreign_epoch_resend_is_ambiguous_without_dispatch() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(103);
    rusqlite::Connection::open(h.root.join("store.db")).unwrap().execute(
        "INSERT INTO share_calls(peer_fp,share_id,uuid_ms,digest,epoch,state,attempt,owner,created_ms) VALUES (?1,?2,?3,?4,'foreign-epoch','not_run',1,'old-owner',?3)",
        rusqlite::params![h.peer_fp,id,i64::try_from(unix_now_ms()).unwrap(),vec![0u8;32]],
    ).unwrap();
    for _ in 0..2 {
        error(
            &phone.call(&id, "messages.send").await,
            ERR_DISPATCH_AMBIGUOUS,
            false,
        );
    }
    assert_eq!(stored_share(&h.root, &id).0, "not_run");
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_real_exposure_applier_fences_withdrawal_and_reexposure() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let (_runtimes, _router, runtime) = build_runtimes_with_control(Arc::clone(&context.shared));
    runtime
        .peers
        .lock()
        .unwrap()
        .get_mut(&context.peer.public_key)
        .unwrap()
        .admission = Arc::clone(&context.admission);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let (entered, reached) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    *context.admission.before_final_start.lock().unwrap() = Some((entered, wait));
    let id = share_id(104);
    phone
        .send(
            &share_call_header(&id, "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    reached.await.unwrap();
    for share in [Vec::<ExposeEntry>::new(), vec![operation("messages.send")]] {
        let raw = serde_json::json!({"device_key_path":"/tmp/fed-test.key","listen_addr":"127.0.0.1:7841",
            "expose_profiles":{"test":{"expose":[operation("messages.send")],"share_operations":share}},
            "peers":[{"name":"peer","public_key_hex":h.peer_public.to_hex(),"expose_profile":"test","bind_identity":{"session":"peer-session"}}]});
        let profile = Profile::parse(&raw.to_string(), runtime.shared.keypair.public()).unwrap();
        let applier = Arc::clone(&runtime);
        assert_eq!(
            tokio::task::spawn_blocking(move || applier.apply(&profile))
                .await
                .unwrap(),
            Ok(())
        );
    }
    assert_eq!(
        &*context.admission.lock_state().share_operations,
        &[operation("messages.send")]
    );
    release.send(()).unwrap();
    // Allowed anew, but not by the list that admitted it: the phone may retry.
    error(&phone.next().await, "fed_not_ready", true);
    assert_eq!(stored_share(&h.root, &id).0, "not_run");
    assert_eq!(
        dispatch.dispatched_calls(),
        0,
        "real profile reload must invalidate captured share authority"
    );
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_edit_wakes_policy_reload_and_changes_admission_on_a_live_session() {
    use crate::{store::DeviceConfiguration, trust_management};
    use subc_client_rs::HandlerOutcome;

    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    context.admission.lock_state().share_operations = Arc::from([]);
    h.store
        .edit_device_configuration(|state| {
            *state = DeviceConfiguration::from_profile(&context.shared.profile);
            Ok(())
        })
        .unwrap();
    h.store
        .roster_upsert(h.peer_public, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    let revision = h.store.device_configuration_revision().unwrap();
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&context.shared));
    runtime
        .peers
        .lock()
        .unwrap()
        .get_mut(&context.peer.public_key)
        .unwrap()
        .admission = Arc::clone(&context.admission);
    // Use a slow backstop so the test exercises the local wake instead of periodic reloads.
    let mut store_changes = h.store.management_signals.device_configuration_changes();
    let worker = runtime.watch_device_configuration(revision, Duration::from_secs(3600));
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    error(
        &phone.call(&share_id(1), "messages.send").await,
        "fed_not_exposed",
        true,
    );
    assert_eq!(dispatch.dispatched_calls(), 0);

    for add in [true, false] {
        let reply = trust_management::handle_with(
            Arc::clone(&h.store),
            context.shared.keypair.public(),
            Some(&subc_protocol::Principal::Direct),
            &serde_json::json!({"method": trust_management::EXPOSE_EDIT, "params": {
                "add": add, "group": "test", "module": "messages", "operation": "messages.send", "share": true
            }}),
            true,
            |_| {
                assert!(add, "removing a share grant must not prompt");
                std::future::ready(Ok(()))
            },
        )
        .await;
        assert!(matches!(reply, HandlerOutcome::Response(_)), "{reply:?}");
        assert!(store_changes.has_changed().unwrap());
        store_changes.borrow_and_update();
        timeout(Duration::from_secs(30), async {
            loop {
                let changed = context.admission.changed.notified();
                let granted = !context.admission.lock_state().share_operations.is_empty();
                if granted == add {
                    break;
                }
                changed.await;
            }
        })
        .await
        .expect("committed share edit did not reach the live admission state");
        let frame = phone
            .call(&share_id(if add { 2 } else { 3 }), "messages.send")
            .await;
        if add {
            assert_eq!(frame.body, b"answer");
        } else {
            error(&frame, "fed_not_exposed", true);
        }
        assert_eq!(dispatch.dispatched_calls(), 1);
    }
    drop(phone);
    context.shared.shutdown.cancel();
    worker.await.unwrap();
    drop((runtime, context, session));
    h.cleanup();
}

#[tokio::test]
async fn share_maintenance_sweeps_stranded_rows_while_serving_is_ready() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _dispatch) = context(&mut h);
    assert!(h.store.share_ready());
    let id = share_id(105);
    rusqlite::Connection::open(h.root.join("store.db")).unwrap().execute(
        "INSERT INTO share_calls(peer_fp,share_id,uuid_ms,digest,epoch,state,attempt,owner,created_ms) VALUES (?1,?2,?3,?4,?5,'running',1,'dead-owner',?3)",
        rusqlite::params![h.peer_fp,id,i64::try_from(unix_now_ms()).unwrap(),vec![0u8;32],h.store.ledger_epoch()],
    ).unwrap();
    let sweep = tokio::spawn(share_serving::maintenance(Arc::clone(&context.shared)));
    timeout(Duration::from_secs(10), async {
        while stored_share(&h.root, &id).0 != "ambiguous" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("periodic maintenance must recover dead owners without a restart or resend");
    assert!(h.store.share_ready());
    context.shared.shutdown.cancel();
    sweep.await.unwrap();
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_maintenance_drains_full_batches_and_wakes_at_peer_cap() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    let db = || rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    let stamp = |age: Duration| {
        i64::try_from(unix_now_ms().saturating_sub(age.as_millis() as u64 + 1000)).unwrap()
    };
    let aged = stamp(SHARE_ROW_RETENTION);
    let body_aged = stamp(SHARE_BODY_RETENTION);
    let seed = |prefix: &str, count: usize, created: i64, settled: i64| {
        db().execute(
            "WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i < ?1)
             INSERT INTO share_calls(peer_fp,share_id,uuid_ms,digest,epoch,state,attempt,owner,
                                     outcome_kind,outcome_body,created_ms,settled_ms)
             SELECT ?2, ?3 || i, ?4, zeroblob(32), ?5, 'recorded', 1, 'settled', 'response', x'01', ?4, ?6
             FROM seq",
            rusqlite::params![i64::try_from(count).unwrap(), h.peer_fp, prefix, created, h.store.ledger_epoch(), settled],
        ).unwrap();
    };
    seed("old", 260, aged, aged);
    seed("body", 260, body_aged, body_aged);
    let sweep = tokio::spawn(share_serving::maintenance(Arc::clone(&context.shared)));
    timeout(Duration::from_secs(30), async {
        loop {
            let remaining: (i64, i64) = db()
                .query_row(
                    "SELECT COUNT(*), COUNT(outcome_body) FROM share_calls",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            if remaining == (260, 0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("full row and body batches should continue without another periodic tick");

    seed("cap", SHARE_ROWS_MAX - 260, aged, aged);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    error(
        &phone.call(&share_id(108), "messages.send").await,
        "fed_busy",
        true,
    );
    // Draining a full peer's rows can outlast the test phone's keepalive
    // window. Check that the peer can call again on a fresh session after the
    // sweep, rather than expecting an idle connection to stay alive.
    drop(phone);
    timeout(Duration::from_secs(30), async {
        loop {
            let rows: i64 = db()
                .query_row("SELECT COUNT(*) FROM share_calls", [], |row| row.get(0))
                .unwrap();
            if rows == 260 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the cap refusal should wake retention without waiting for the next tick");
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    assert_eq!(
        phone.call(&share_id(109), "messages.send").await.body,
        b"answer"
    );
    let boundary: i64 = db()
        .query_row(
            "SELECT through_uuid_ms FROM share_prune_boundary WHERE peer_fp=?1",
            [&h.peer_fp],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(boundary, aged);
    context.shared.shutdown.cancel();
    sweep.await.unwrap();
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_replay_precedes_fresh_pre_authorization_refusal() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(106);
    assert_eq!(phone.call(&id, "messages.send").await.body, b"answer");
    context.admission.lock_state().share_operations = Arc::from([]);
    assert_eq!(
        phone.call(&id, "messages.send").await.body,
        b"answer",
        "replay must not consume a failed pre-authorization result"
    );
    error(
        &phone.call(&share_id(107), "messages.send").await,
        "fed_not_exposed",
        true,
    );
    assert_eq!(dispatch.dispatched_calls(), 1);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_static_peer_snapshot_loss_is_not_peer_removal() {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        peer_key,
        accepted_tx: _accepted,
        control_tx: _control,
    } = dormant_relay_test_manager("share-static-snapshot");
    let context = manager.preparation_context();
    context
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(LocalCatalog {
            outbound_projection_revision: None,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            generation: 1,
            modules: Vec::new(),
        }))));
    let mut phone = Phone::open(&context, &peer_key, false, Some("share")).await;
    phone.ready().await;
    assert_eq!(manager.runtime.origin, PeerOrigin::StaticProfile);
    manager
        .apply_control(PeerControl::SnapshotWithdrawn, &mut None, &mut None)
        .await;
    assert!(!manager.withdrawn);
    assert!(
        timeout(Duration::from_secs(2), phone.next()).await.is_err(),
        "losing discovery must not remove a statically configured peer's share"
    );
    shared.shutdown.cancel();
    drop(phone);
    drop(context);
    drop(manager);
    drop(shared);
    let _ = std::fs::remove_dir_all(root);
}

// Framed shares use the same canonicalizer and dispatch entry point as ordinary
// framed calls, but durable lookup must precede all payload admission checks.
fn share_v2_catalog(context: &SessionPreparation, limit: Option<u64>) {
    share_v2_catalog_for_module(context, "messages", limit);
}

fn share_v2_catalog_for_module(context: &SessionPreparation, module: &str, limit: Option<u64>) {
    context
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(LocalCatalog {
            outbound_projection_revision: None,
            sharing: Default::default(),
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            generation: 2,
            modules: vec![fed_core::catalog::LocalModule {
                provides: Vec::new(),
                module_id: module.into(),
                module_version: "1.0.0".into(),
                management_concurrency: fed_core::catalog::WireConcurrency::Serial,
                operation_payload: limit
                    .map(|n| [("messages.send".into(), n)].into())
                    .unwrap_or_default(),
                operation_delivery: Default::default(),
                concurrency: None,
                tools: Vec::new(),
                management: Some(fed_core::catalog::ManagementSurface {
                    operations: vec![fed_core::catalog::ManagementOp {
                        payload_max_bytes: None,
                        name: "messages.send".into(),
                        kind: fed_core::catalog::WireOpKind::Mutate,
                    }],
                    config_schema: serde_json::json!({}),
                }),
            }],
        }))));
}

fn share_v2_body(payload: &[u8]) -> Vec<u8> {
    subc_protocol::framed_body::encode(
        &serde_json::json!({"method":"messages.send","params":{}}),
        payload,
    )
    .unwrap()
}

async fn share_v2_send(phone: &mut Phone, id: &str, body: &[u8]) -> FedFrame {
    share_v2_send_to_module(phone, id, "messages", body).await
}

async fn share_v2_send_to_module(
    phone: &mut Phone,
    id: &str,
    module: &str,
    body: &[u8],
) -> FedFrame {
    phone
        .send(&share_framed_call_header(id, module).unwrap(), body)
        .await;
    let reply = phone.next().await;
    assert!(matches!(&reply.header, FedHeader::ShareResult { share_id, .. } if share_id == id));
    reply
}

fn share_v2_observation(name: &str, frame: &FedFrame) -> serde_json::Value {
    let FedHeader::ShareResult {
        kind, never_ran, ..
    } = frame.header
    else {
        panic!("{frame:?}")
    };
    let header =
        share_result_header("0192f3a4-5b6c-7d8e-9f01-23456789abcd", kind, never_ran).unwrap();
    serde_json::json!({"name":name,"header":String::from_utf8(header).unwrap(),"body_hex":hex::encode(&frame.body)})
}

async fn share_v2_admission_cases() -> serde_json::Value {
    let app_features = [fed_core::session::FEATURE_FRAMED_CALLS_V1, FEATURE_MGMT_V1];
    let mut h = Harness::new_with_phone_hello(
        &app_features,
        false,
        PhoneHello::Params(params("peer", INC_B, &app_features, 60_000)),
    )
    .await;
    assert!(
        h.negotiated.peer_supports_framed_calls(),
        "the app negotiated ordinary framed calls"
    );
    let (context, session, _events, dispatch) = context_for_module(&mut h, "example-module");
    share_v2_catalog_for_module(&context, "example-module", Some(8));
    let mut phone = Phone::open_v2(&context, &h.phone_keypair).await;
    phone.ready().await;
    let mut cases = Vec::new();
    let id = share_id(9001);
    let body = share_v2_body(b"\x00\xffphoto");
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
        body: br#"{"upload_id":"u-41"}"#.to_vec(),
        binary: false,
    });
    let first = share_v2_send_to_module(&mut phone, &id, "example-module", &body).await;
    assert!(matches!(
        first.header,
        FedHeader::ShareResult {
            kind: ShareResultKind::Response,
            ..
        }
    ));
    cases.push(share_v2_observation(
        "framed_without_framed_calls_on_share_session",
        &first,
    ));
    assert_eq!(dispatch.dispatched_bodies(), vec![(body.clone(), true)]);
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    let digest: Vec<u8> = conn
        .query_row(
            "SELECT digest FROM share_calls WHERE share_id=?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    use sha2::{Digest, Sha256};
    let mut expected = Sha256::new();
    expected.update(14u64.to_be_bytes());
    expected.update(b"example-module");
    expected.update((body.len() as u64).to_be_bytes());
    expected.update(&body);
    assert_eq!(digest, expected.finalize().to_vec());
    let mut second = Phone::open_v2(&context, &h.phone_keypair).await;
    second.ready().await;
    share_v2_catalog_for_module(&context, "example-module", None);
    let replay = share_v2_send_to_module(&mut second, &id, "example-module", &body).await;
    assert_eq!(
        first, replay,
        "recorded replay ignores a later catalog withdrawal"
    );
    cases.push(share_v2_observation(
        "recorded_replay_second_session_after_catalog_change",
        &replay,
    ));
    let head = br#"{ "params": {}, "method": "messages.send" }"#;
    let mut equal = (head.len() as u32).to_be_bytes().to_vec();
    equal.extend_from_slice(head);
    equal.extend_from_slice(b"\x00\xffphoto");
    let replay = share_v2_send_to_module(&mut second, &id, "example-module", &equal).await;
    assert_eq!(first, replay);
    cases.push(share_v2_observation(
        "canonically_equal_head_replays",
        &replay,
    ));
    let conflict = share_v2_send_to_module(
        &mut second,
        &id,
        "example-module",
        &share_v2_body(b"changed"),
    )
    .await;
    error(&conflict, ERR_SHARE_ID_CONFLICT, false);
    cases.push(share_v2_observation(
        "different_payload_conflicts",
        &conflict,
    ));
    let no_decl =
        share_v2_send_to_module(&mut second, &share_id(9002), "example-module", &body).await;
    error(&no_decl, "fed_payload_not_accepted", true);
    cases.push(share_v2_observation(
        "payload_declaration_missing",
        &no_decl,
    ));
    share_v2_catalog_for_module(&context, "example-module", Some(1));
    let large =
        share_v2_send_to_module(&mut second, &share_id(9003), "example-module", &body).await;
    error(&large, "fed_payload_too_large", true);
    cases.push(share_v2_observation("payload_over_operation_limit", &large));
    context.admission.lock_state().share_operations = Vec::new().into();
    let hidden =
        share_v2_send_to_module(&mut second, &share_id(9004), "example-module", &body).await;
    error(&hidden, "fed_not_exposed", true);
    cases.push(share_v2_observation("exposure_precedes_payload", &hidden));
    second
        .send(
            &share_framed_call_header(&share_id(9005), "absent").unwrap(),
            &body,
        )
        .await;
    let unknown = second.next().await;
    error(&unknown, "fed_unknown_module", true);
    cases.push(share_v2_observation(
        "unknown_module_precedes_payload",
        &unknown,
    ));
    context.admission.lock_state().share_operations = vec![ExposeEntry::Operation {
        module: "example-module".into(),
        operation: "messages.send".into(),
    }]
    .into();
    share_v2_catalog_for_module(&context, "example-module", Some(8));
    let retry_id = share_id(9006);
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::NotDispatched(
        "whole-call proof".into(),
        None,
    ));
    let retry = share_v2_send_to_module(&mut second, &retry_id, "example-module", &body).await;
    error(&retry, "fed_target_unavailable", true);
    cases.push(share_v2_observation(
        "whole_call_proof_records_not_run",
        &retry,
    ));
    share_v2_catalog_for_module(&context, "example-module", None);
    let retry = share_v2_send_to_module(&mut second, &retry_id, "example-module", &body).await;
    error(&retry, "fed_payload_not_accepted", true);
    cases.push(share_v2_observation(
        "not_run_rechecks_current_catalog",
        &retry,
    ));
    assert_eq!(dispatch.dispatched_calls(), 2);
    let malformed = [
        ("short_body", vec![0, 0, 0]),
        ("zero_head", vec![0, 0, 0, 0]),
        ("head_over_65536", 65_537u32.to_be_bytes().to_vec()),
        (
            "head_past_body",
            [3u32.to_be_bytes().as_slice(), b"{}"].concat(),
        ),
        (
            "non_json_head",
            [1u32.to_be_bytes().as_slice(), b"x"].concat(),
        ),
        (
            "array_head",
            [2u32.to_be_bytes().as_slice(), b"[]"].concat(),
        ),
        (
            "bad_management_head",
            [2u32.to_be_bytes().as_slice(), b"{}"].concat(),
        ),
        ("duplicate_head_key", {
            let head = br#"{"method":"a","method":"b","params":{}}"#;
            [(head.len() as u32).to_be_bytes().as_slice(), head].concat()
        }),
    ];
    for (name, raw) in malformed {
        let bad = share_v2_send_to_module(&mut second, &id, "example-module", &raw).await;
        error(&bad, ERR_BAD_CALL, false);
        let mut case = share_v2_observation(name, &bad);
        case["request_body_hex"] = serde_json::json!(hex::encode(raw));
        cases.push(case);
    }
    assert_eq!(dispatch.dispatched_calls(), 2);
    drop(session);
    h.cleanup();
    serde_json::json!({"release":"share-v2-vectors-v1.1","framed_body_hex":hex::encode(body),"request_digest_hex":hex::encode(digest),"cases":cases})
}

#[tokio::test]
async fn share_v2_admission_vectors_match_production() {
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&share_v2_admission_cases().await).unwrap()
    );
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/share-v2/admission.json");
    if std::env::var_os("SHARE_V2_GENERATE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            bytes,
            "regenerate share-v2 vectors from production"
        );
    }
}

fn share_v2_declaration(header: &[u8], len: usize) -> Vec<u8> {
    [
        (header.len() as u32).to_le_bytes().as_slice(),
        header,
        (len as u32).to_le_bytes().as_slice(),
    ]
    .concat()
}

async fn share_v2_budget_cases() -> serde_json::Value {
    let mut cases = Vec::new();
    for byte_budget in [false, true] {
        let mut h = Harness::new(&[]).await;
        let (context, session, _events, dispatch) = context_for_module(&mut h, "example-module");
        share_v2_catalog_for_module(&context, "example-module", Some(8_388_608));
        let mut phone = Phone::open_v2(&context, &h.phone_keypair).await;
        phone.ready().await;
        let id = share_id(9100);
        let mut charged = 0;
        let mut calls = 0;
        if byte_budget {
            let mut head = serde_json::json!({"method":"messages.send","params":{"padding":""}});
            let padding = 65_536 - serde_json::to_vec(&head).unwrap().len();
            head["params"]["padding"] = serde_json::json!("x".repeat(padding));
            let replay_body =
                subc_protocol::framed_body::encode(&head, &vec![0; 8_388_608]).unwrap();
            assert_eq!(replay_body.len(), SHARE_FRAMED_BODY_MAX);
            while charged < SHARE_V2_BYTES_MAX {
                let len = SHARE_FRAMED_BODY_MAX.min(SHARE_V2_BYTES_MAX - charged);
                let body = if len == SHARE_FRAMED_BODY_MAX {
                    replay_body.clone()
                } else {
                    vec![0; len]
                };
                let reply = share_v2_send_to_module(&mut phone, &id, "example-module", &body).await;
                if len == SHARE_FRAMED_BODY_MAX {
                    assert!(matches!(
                        reply.header,
                        FedHeader::ShareResult {
                            kind: ShareResultKind::Response,
                            ..
                        }
                    ));
                } else {
                    error(&reply, ERR_BAD_CALL, false);
                }
                charged += len;
                calls += 1;
            }
            assert_eq!(charged, 88_080_384);
            assert_eq!(calls, 11);
            assert_eq!(dispatch.dispatched_calls(), 1);
        } else {
            for i in 0..64 {
                let reply = if i % 2 == 0 {
                    share_v2_send_to_module(
                        &mut phone,
                        &id,
                        "example-module",
                        &share_v2_body(b"photo"),
                    )
                    .await
                } else {
                    share_v2_send_to_module(
                        &mut phone,
                        &share_id(9200 + i),
                        "example-module",
                        &[0, 0, 0, 0],
                    )
                    .await
                };
                if i % 2 == 0 {
                    assert!(matches!(
                        reply.header,
                        FedHeader::ShareResult {
                            kind: ShareResultKind::Response,
                            ..
                        }
                    ));
                } else {
                    error(&reply, ERR_BAD_CALL, false);
                }
                calls += 1;
            }
            assert_eq!(
                dispatch.dispatched_calls(),
                1,
                "replays count but do not dispatch"
            );
        }
        let header = share_framed_call_header(&id, "example-module").unwrap();
        phone
            .noise
            .send_chunk(&mut phone.stream, &share_v2_declaration(&header, 1))
            .await
            .unwrap();
        let bye = phone.next().await;
        assert!(
            matches!(&bye.header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation"),
            "{bye:?}"
        );
        cases.push(serde_json::json!({"name":if byte_budget {"byte_cap_exact_then_one_more"} else {"64_calls_including_replays_and_refusals_then_65th"},
            "accepted_calls": calls, "declared_bytes":if byte_budget {serde_json::json!(charged)} else {serde_json::Value::Null}, "next_declaration_bytes":1,"answer":"fed_protocol_violation"}));
        drop(session);
        h.cleanup();
    }
    serde_json::json!({"release":"share-v2-vectors-v1.1","cases":cases})
}

#[tokio::test]
async fn share_v2_budget_vectors_match_production() {
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&share_v2_budget_cases().await).unwrap()
    );
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/share-v2/budgets.json");
    if std::env::var_os("SHARE_V2_GENERATE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

async fn share_v2_negotiation_cases() -> serde_json::Value {
    let mut cases = Vec::new();
    for (sweep, catalog, v2, expect_v1, expect_v2, mode, expected_answer) in [
        (false, false, false, false, false, "unavailable", "not_sent"),
        (false, false, true, false, false, "unavailable", "not_sent"),
        (false, true, false, false, false, "unavailable", "not_sent"),
        (false, true, true, false, false, "unavailable", "not_sent"),
        (
            true,
            false,
            false,
            true,
            false,
            "v1",
            "fed_protocol_violation",
        ),
        (
            true,
            false,
            true,
            true,
            false,
            "v1",
            "fed_protocol_violation",
        ),
        (
            true,
            true,
            false,
            true,
            true,
            "v1",
            "fed_protocol_violation",
        ),
        (true, true, true, true, true, "v2", "response"),
    ] {
        let mut h = Harness::new(&[]).await;
        let (context, session, _events, _) = context_for_module(&mut h, "example-module");
        h.store.set_share_ready_for_test(sweep);
        if catalog {
            share_v2_catalog_for_module(&context, "example-module", Some(8));
        } else {
            context.shared.catalog_tx.send_replace(None);
        }
        let mut phone = if v2 {
            Phone::open_v2(&context, &h.phone_keypair).await
        } else {
            Phone::open(&context, &h.phone_keypair, false, Some("share")).await
        };
        let FedHeader::Hello(hello) = phone.next().await.header else {
            panic!("hello first")
        };
        assert_eq!(
            hello
                .features
                .iter()
                .any(|f| f == fed_core::session::FEATURE_SHARE_V1),
            expect_v1
        );
        assert_eq!(
            hello
                .features
                .iter()
                .any(|f| f == fed_core::session::FEATURE_SHARE_V2),
            expect_v2
        );
        let ready = phone.next().await;
        let mut answer = "not_sent";
        if mode == "unavailable" {
            assert!(
                matches!(&ready.header, FedHeader::Bye {code,..} if code == BYE_SHARE_UNAVAILABLE)
            );
        } else {
            assert_eq!(ready.header, FedHeader::ShareReady);
            phone
                .send(
                    &share_framed_call_header(&share_id(9250), "example-module").unwrap(),
                    &share_v2_body(b"photo"),
                )
                .await;
            let result = phone.next().await;
            answer = match &result.header {
                FedHeader::ShareResult {
                    kind: ShareResultKind::Response,
                    ..
                } => "response",
                FedHeader::Bye { code, .. } if code == "fed_protocol_violation" => {
                    "fed_protocol_violation"
                }
                other => panic!("unexpected negotiation outcome: {other:?}"),
            };
        }
        assert_eq!(answer, expected_answer);
        cases.push(serde_json::json!({"boot_sweep":sweep,"catalog_loaded":catalog,"phone_share_v2":v2,
            "computer_share_features":hello.features.into_iter().filter(|f| f.starts_with("share-")).collect::<Vec<_>>(),
            "mode":mode,"framed_call_answer":answer}));
        drop(session);
        h.cleanup();
    }
    serde_json::json!({"release":"share-v2-vectors-v1.1","cases":cases})
}

#[tokio::test]
async fn share_v2_negotiation_vectors_match_production() {
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&share_v2_negotiation_cases().await).unwrap()
    );
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/share-v2/negotiation.json");
    if std::env::var_os("SHARE_V2_GENERATE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

async fn share_v2_lifecycle_cases() -> serde_json::Value {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context_for_module(&mut h, "example-module");
    share_v2_catalog_for_module(&context, "example-module", Some(8_388_608));
    let gate = dispatch.gate_dispatches();
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
        body: br#"{"ok":true}"#.to_vec(),
        binary: false,
    });
    let body = share_v2_body(&vec![0; 8_388_608]);
    let mut first = Phone::open_v2(&context, &h.phone_keypair).await;
    first.ready().await;
    first
        .send(
            &share_framed_call_header(&share_id(9301), "example-module").unwrap(),
            &body,
        )
        .await;
    dispatched(&dispatch, 1).await;
    let mut second = Phone::open_v2(&context, &h.phone_keypair).await;
    second.ready().await;
    assert!(
        matches!(&first.next().await.header, FedHeader::Bye {code,..} if code == BYE_SHARE_REPLACED)
    );
    second
        .send(
            &share_framed_call_header(&share_id(9302), "example-module").unwrap(),
            &body,
        )
        .await;
    dispatched(&dispatch, 2).await;
    let pool = context.share_slot.credit_pool();
    let charged_per_body = 2 * body.len();
    let available = SHARE_PEER_BYTES_MAX - 2 * charged_per_body;
    assert_eq!(pool.available_permits(), available);
    assert!(matches!(
        Arc::clone(&pool).try_acquire_many_owned(charged_per_body as u32),
        Err(tokio::sync::TryAcquireError::NoPermits)
    ));
    // The first two reservations leave less room than another large body needs.
    let mut third = Phone::open_v2(&context, &h.phone_keypair).await;
    third.ready().await;
    let sending = tokio::spawn(async move {
        third
            .send(
                &share_framed_call_header(&share_id(9303), "example-module").unwrap(),
                &body,
            )
            .await;
        third
    });
    gate.add_permits(1);
    let mut third = timeout(Duration::from_secs(30), sending)
        .await
        .unwrap()
        .unwrap();
    dispatched(&dispatch, 3).await;
    gate.add_permits(2);
    let answer = third.next().await;
    assert!(matches!(
        answer.header,
        FedHeader::ShareResult {
            kind: ShareResultKind::Response,
            ..
        }
    ));
    let mut large = share_v2_observation(
        "newest_wins_large_detached_calls_backpressure_until_room",
        &answer,
    );
    large["charged_per_body"] = serde_json::json!(charged_per_body);
    large["pool_available_with_two_calls"] = serde_json::json!(available);
    let mut cases = vec![large];
    drop(session);
    h.cleanup();

    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context_for_module(&mut h, "example-module");
    share_v2_catalog_for_module(&context, "example-module", Some(8));
    let gate = dispatch.gate_dispatches();
    let id = share_id(9350);
    let body = share_v2_body(b"photo");
    let mut first = Phone::open_v2(&context, &h.phone_keypair).await;
    first.ready().await;
    first
        .send(
            &share_framed_call_header(&id, "example-module").unwrap(),
            &body,
        )
        .await;
    dispatched(&dispatch, 1).await;
    h.store.set_share_ready_for_test(false);
    h.store.share_boot_sweep().unwrap();
    let mut replay = Phone::open_v2(&context, &h.phone_keypair).await;
    replay.ready().await;
    let answer = share_v2_send_to_module(&mut replay, &id, "example-module", &body).await;
    error(&answer, ERR_DISPATCH_AMBIGUOUS, false);
    cases.push(share_v2_observation(
        "boot_sweep_of_framed_running_row",
        &answer,
    ));
    assert_eq!(dispatch.dispatched_calls(), 1);
    gate.add_permits(1);
    drop(session);
    h.cleanup();
    serde_json::json!({"release":"share-v2-vectors-v1.1","cases":cases})
}

#[tokio::test]
async fn share_v2_lifecycle_vectors_match_production() {
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&share_v2_lifecycle_cases().await).unwrap()
    );
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/share-v2/lifecycle.json");
    if std::env::var_os("SHARE_V2_GENERATE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

#[tokio::test]
async fn share_v2_declaration_at_lifetime_boundary() {
    for in_time in [false, true] {
        let mut h = Harness::new(&[]).await;
        let (context, session, _events, dispatch) = context_for_module(&mut h, "example-module");
        share_v2_catalog_for_module(&context, "example-module", Some(64));
        let mut phone = Phone::open_v2(&context, &h.phone_keypair).await;
        phone.ready().await;
        let id = share_id(9650);
        let header = share_framed_call_header(&id, "example-module").unwrap();
        let body = share_v2_body(b"photo");
        let declaration = share_v2_declaration(&header, body.len());

        tokio::time::pause();
        for _ in 0..299 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            phone
                .send(&fed_core::session::keepalive_header(None), &[])
                .await;
            send_peer_wire_frame(&mut h, fed_core::session::keepalive_header(None), &[]).await;
        }
        if in_time {
            phone
                .noise
                .send_chunk(&mut phone.stream, &declaration)
                .await
                .unwrap();
            let pool = context.share_slot.credit_pool();
            timeout(Duration::from_millis(100), async {
                while pool.available_permits() != SHARE_PEER_BYTES_MAX - body.len() * 2 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("the pre-expiry declaration occupies the share slot");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        // The lifetime is simulated, but SQLite and the dispatch task work
        // on wall time. Don't let their deadlines auto-advance while waiting.
        tokio::time::resume();
        if in_time {
            phone
                .noise
                .send_chunk(&mut phone.stream, &body)
                .await
                .unwrap();
            let result = phone.next().await;
            assert!(
                matches!(
                    result.header,
                    FedHeader::ShareResult {
                        kind: ShareResultKind::Response,
                        ..
                    }
                ),
                "already declared body must finish: {result:?}"
            );
            assert_eq!(dispatch.dispatched_calls(), 1);
        } else {
            // The expiry bye may already have reached the phone; either way
            // these bytes cannot start another call after the deadline.
            let wire = encode_frame(&header, &body).unwrap();
            let _ = phone.noise.send_chunk(&mut phone.stream, &wire).await;
        }
        let bye = phone.next().await;
        assert!(
            matches!(bye.header, FedHeader::Bye { ref code, .. } if code == BYE_SHARE_EXPIRED),
            "{bye:?}"
        );
        assert_eq!(dispatch.dispatched_calls(), usize::from(in_time));
        drop(session);
        h.cleanup();
    }
}

#[tokio::test]
async fn share_v2_lifetime_is_300_seconds() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    let mut phone = Phone::open_v2(&context, &h.phone_keypair).await;
    phone.ready().await;
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    loop {
        tokio::select! {
            result = phone.next() => {
                assert!(matches!(&result.header, FedHeader::Bye {code,..} if code == BYE_SHARE_EXPIRED));
                break;
            }
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                assert!(started.elapsed() < Duration::from_secs(310));
                phone.send(&fed_core::session::keepalive_header(None), &[]).await;
                send_peer_wire_frame(&mut h, fed_core::session::keepalive_header(None), &[]).await;
            }
        }
    }
    assert!(started.elapsed() >= SHARE_V2_LIFETIME - Duration::from_secs(1));
    tokio::time::resume();
    drop(session);
    h.cleanup();
}

// Let hello flush normally, then block the next write before any share_ready
// bytes are handed to the stream.
struct HeldShareReady {
    stream: DuplexStream,
    hello_flushed: bool,
    attempted: Option<oneshot::Sender<()>>,
    release: Option<oneshot::Receiver<()>>,
}

impl AsyncRead for HeldShareReady {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for HeldShareReady {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.hello_flushed {
            if let Some(attempted) = self.attempted.take() {
                let _ = attempted.send(());
            }
            if let Some(release) = &mut self.release {
                ready!(Pin::new(release).poll(cx)).map_err(io::Error::other)?;
                self.release = None;
            }
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        self.hello_flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn share_lifetime_starts_after_the_ready_write() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    let (attempted, writing) = oneshot::channel();
    let (release, held) = oneshot::channel();
    let mut phone = Phone::open_with_stream(
        &context,
        &h.phone_keypair,
        false,
        Some("share"),
        &HelloAnnouncement::default(),
        &[FEATURE_MGMT_V1],
        move |stream, hello| {
            // The deliberate write stall is shorter than the driver's
            // negotiated three-heartbeat write and read deadlines.
            hello.keepalive_interval_ms = 10_000;
            Box::new(HeldShareReady {
                stream,
                hello_flushed: false,
                attempted: Some(attempted),
                release: Some(held),
            })
        },
    )
    .await;
    assert!(matches!(phone.next().await.header, FedHeader::Hello(_)));
    timeout(Duration::from_secs(30), writing)
        .await
        .expect("the ready write must reach the transport")
        .unwrap();

    tokio::time::pause();
    for _ in 0..20 {
        phone
            .send(&fed_core::session::keepalive_header(None), &[])
            .await;
        send_peer_wire_frame(&mut h, fed_core::session::keepalive_header(None), &[]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    release.send(()).unwrap();
    assert_eq!(phone.next().await.header, FedHeader::ShareReady);
    let ready_at = tokio::time::Instant::now();
    loop {
        tokio::select! {
            result = phone.next() => {
                assert!(matches!(result.header, FedHeader::Bye { code, .. } if code == BYE_SHARE_EXPIRED));
                break;
            }
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                assert!(ready_at.elapsed() < SHARE_LIFETIME + Duration::from_secs(10));
                phone.send(&fed_core::session::keepalive_header(None), &[]).await;
                send_peer_wire_frame(&mut h, fed_core::session::keepalive_header(None), &[]).await;
            }
        }
    }
    assert!(
        ready_at.elapsed() >= SHARE_LIFETIME - Duration::from_secs(1),
        "only {:?} of the lifetime remained after the ready write",
        ready_at.elapsed()
    );
    tokio::time::resume();
    drop(session);
    h.cleanup();
}

async fn share_v2_precedence(pair: u8) {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    share_v2_catalog(&context, Some(0));
    let mut phone = Phone::open_v2(&context, &h.phone_keypair).await;
    phone.ready().await;
    let (module, expected) = match pair {
        0 => {
            context.admission.lock_state().roster_entry =
                Some(RosterEntry::local(LocalTrust::Pending, 1));
            ("absent", "fed_not_exposed")
        }
        1 => {
            context.admission.lock_state().share_operations = Arc::from([]);
            ("absent", "fed_unknown_module")
        }
        2 => {
            context.admission.lock_state().share_operations = Arc::from([]);
            ("messages", "fed_not_exposed")
        }
        _ => ("messages", "fed_payload_not_accepted"),
    };
    phone
        .send(
            &share_framed_call_header(&share_id(9500 + pair as u64), module).unwrap(),
            &share_v2_body(b"larger than zero"),
        )
        .await;
    error(&phone.next().await, expected, true);
    assert_eq!(dispatch.dispatched_calls(), 0);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_v2_authority_fence_precedes_unknown_module() {
    share_v2_precedence(0).await;
}
#[tokio::test]
async fn share_v2_unknown_module_precedes_operation_exposure() {
    share_v2_precedence(1).await;
}
#[tokio::test]
async fn share_v2_operation_exposure_precedes_payload_declaration() {
    share_v2_precedence(2).await;
}
#[tokio::test]
async fn share_v2_payload_declaration_precedes_payload_size() {
    share_v2_precedence(3).await;
}

#[tokio::test]
async fn share_v2_second_outstanding_call_fails_at_declaration() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    share_v2_catalog(&context, Some(8));
    let gate = dispatch.gate_dispatches();
    let mut phone = Phone::open_v2(&context, &h.phone_keypair).await;
    phone.ready().await;
    phone
        .send(
            &share_framed_call_header(&share_id(9601), "messages").unwrap(),
            &share_v2_body(b"photo"),
        )
        .await;
    dispatched(&dispatch, 1).await;
    let header = share_framed_call_header(&share_id(9602), "messages").unwrap();
    phone
        .noise
        .send_chunk(
            &mut phone.stream,
            &share_v2_declaration(&header, SHARE_FRAMED_BODY_MAX),
        )
        .await
        .unwrap();
    let bye = phone.next().await;
    assert!(matches!(&bye.header, FedHeader::Bye {code,..} if code == "fed_protocol_violation"));
    assert_eq!(dispatch.dispatched_calls(), 1);
    gate.add_permits(1);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_v2_failures_without_whole_call_proof_are_ambiguous() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    share_v2_catalog(&context, Some(8));
    let mut phone = Phone::open_v2(&context, &h.phone_keypair).await;
    phone.ready().await;
    for (i, outcome) in [
        crate::forwarder::DispatchOutcome::Unavailable("partial write".into(), None),
        crate::forwarder::DispatchOutcome::Internal("unknown attempt".into()),
    ]
    .into_iter()
    .enumerate()
    {
        dispatch.set_scripted_outcome(outcome);
        let id = share_id(9700 + i as u64);
        let body = share_v2_body(b"photo");
        error(
            &share_v2_send(&mut phone, &id, &body).await,
            ERR_DISPATCH_AMBIGUOUS,
            false,
        );
        error(
            &share_v2_send(&mut phone, &id, &body).await,
            ERR_DISPATCH_AMBIGUOUS,
            false,
        );
    }
    assert_eq!(dispatch.dispatched_calls(), 2);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_v1_advertises_after_sweep_without_catalog() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    context.shared.catalog_tx.send_replace(None);
    assert!(h.store.share_ready());
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    let FedHeader::Hello(hello) = phone.next().await.header else {
        panic!("hello first")
    };
    assert!(
        hello
            .features
            .iter()
            .any(|f| f == fed_core::session::FEATURE_SHARE_V1),
        "swept stores must advertise v1 even before the catalog loads"
    );
    assert!(!hello
        .features
        .iter()
        .any(|f| f == fed_core::session::FEATURE_SHARE_V2));
    assert_eq!(phone.next().await.header, FedHeader::ShareReady);
    assert!(matches!(
        phone.call(&share_id(9801), "messages.send").await.header,
        FedHeader::ShareResult {
            kind: ShareResultKind::Response,
            ..
        }
    ));
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_unframed_bypasses_exhausted_share_pool_on_v1_and_v2() {
    for v2 in [false, true] {
        let mut h = Harness::new(&[]).await;
        let (context, session, _events, _) = context(&mut h);
        let pool = context.share_slot.credit_pool();
        let held = Arc::clone(&pool)
            .acquire_many_owned(SHARE_PEER_BYTES_MAX as u32)
            .await
            .unwrap();
        let mut phone = if v2 {
            Phone::open_v2(&context, &h.phone_keypair).await
        } else {
            Phone::open(&context, &h.phone_keypair, false, Some("share")).await
        };
        phone.ready().await;
        assert!(matches!(
            phone.call(&share_id(9810), "messages.send").await.header,
            FedHeader::ShareResult {
                kind: ShareResultKind::Response,
                ..
            }
        ));
        assert_eq!(
            pool.available_permits(),
            0,
            "unframed dispatch does not need a reservation"
        );
        drop(held);
        assert_eq!(pool.available_permits(), SHARE_PEER_BYTES_MAX);
        drop(session);
        h.cleanup();
    }
}

#[tokio::test]
async fn share_framed_reservation_releases_on_call_panic() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    share_v2_catalog(&context, Some(8));
    let gate = dispatch.gate_dispatches();
    let pool = context.share_slot.credit_pool();
    let body = share_v2_body(b"photo");
    let mut phone = Phone::open_v2(&context, &h.phone_keypair).await;
    phone.ready().await;
    phone
        .send(
            &share_framed_call_header(&share_id(9820), "messages").unwrap(),
            &body,
        )
        .await;
    dispatched(&dispatch, 1).await;
    assert_eq!(
        pool.available_permits(),
        SHARE_PEER_BYTES_MAX - 2 * body.len()
    );
    // Closing the scripted dispatch gate panics the detached call at its await.
    gate.close();
    timeout(Duration::from_secs(30), async {
        while pool.available_permits() != SHARE_PEER_BYTES_MAX {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("panic must release the full raw-plus-canonical reservation");
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_framed_newest_session_releases_old_reservation_wait() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    share_v2_catalog(&context, Some(8));
    let pool = context.share_slot.credit_pool();
    let held = Arc::clone(&pool)
        .acquire_many_owned((SHARE_PEER_BYTES_MAX - 1) as u32)
        .await
        .unwrap();
    let mut first = Phone::open_v2(&context, &h.phone_keypair).await;
    first.ready().await;
    let id = share_id(9830);
    let body = share_v2_body(b"photo");
    first
        .send(&share_framed_call_header(&id, "messages").unwrap(), &body)
        .await;
    // The queued reservation takes the one free byte without buffering a body.
    timeout(Duration::from_secs(30), async {
        while pool.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the old session must be waiting for the rest of its reservation");
    assert_eq!(dispatch.dispatched_calls(), 0);
    let mut newest = Phone::open_v2(&context, &h.phone_keypair).await;
    newest.ready().await;
    assert!(
        matches!(&first.next().await.header, FedHeader::Bye {code,..} if code == BYE_SHARE_REPLACED)
    );
    timeout(Duration::from_secs(30), async {
        while pool.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("replacement must cancel the old wait and return its partial allocation");
    drop(held);
    assert_eq!(pool.available_permits(), SHARE_PEER_BYTES_MAX);
    assert!(matches!(
        share_v2_send(&mut newest, &id, &body).await.header,
        FedHeader::ShareResult {
            kind: ShareResultKind::Response,
            ..
        }
    ));
    assert_eq!(dispatch.dispatched_calls(), 1);
    assert_eq!(pool.available_permits(), SHARE_PEER_BYTES_MAX);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_session_logs_open_and_close_with_call_count() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _dispatch) = context(&mut h);
    let peer_name = fed_core::pairing::display_safe(&session.peer.name);
    let peer_fp = session.peer.public_key.fingerprint();
    let fp8 = peer_fp[..8].to_owned();
    let mark = crate::rdv_control::install_test_logger();
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    // The serving task logs the open line, so it can land after `share_ready`
    // arrives; wait for it instead of assuming the order.
    async fn wait_for_share_line(mark: usize, fp8: &str, needle: &str) -> String {
        timeout(Duration::from_secs(15), async {
            loop {
                let hit = crate::rdv_control::test_records_since(mark)
                    .into_iter()
                    .find(|record| {
                        record.target == "runtime"
                            && record.level == tracing::Level::INFO
                            && record.message.contains(fp8)
                            && record.message.contains(needle)
                    });
                if let Some(hit) = hit {
                    return hit.message;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("share log line")
    }
    let open = wait_for_share_line(mark, &fp8, "opened a share session").await;
    assert_eq!(
        open,
        format!(
            "opened a share session with a peer peer_id={peer_fp} name={peer_name} share_version=1 address=\"via relay\" call_budget=8 is_quantum_safe=false"
        )
    );
    for suffix in 1..=2 {
        assert_eq!(
            phone.call(&share_id(suffix), "messages.send").await.body,
            b"answer"
        );
    }
    phone
        .send(&fed_core::session::bye_header(BYE_SHARE_DONE, "done"), &[])
        .await;
    let closed = wait_for_share_line(mark, &fp8, "share session with a peer closed").await;
    assert!(
        closed.starts_with(&format!(
            "share session with a peer closed peer_id={peer_fp} name={peer_name} elapsed_ms="
        )),
        "close line names the peer and its lifetime: {closed}"
    );
    assert!(
        closed.contains(&format!(
            " served_count=2 detail=\"peer closed ({BYE_SHARE_DONE})\""
        )),
        "close line carries the call count and the peer's bye: {closed}"
    );
    for needle in ["opened a share session", "share session with a peer closed"] {
        let lines = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|record| {
                record.target == "runtime"
                    && record.level == tracing::Level::INFO
                    && record.message.contains(&fp8)
                    && record.message.contains(needle)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            lines.len(),
            1,
            "one share session leaves exactly one {needle} line"
        );
    }
    drop(session);
    h.cleanup();
}

/// A share refusal is answered even when its audit row cannot be written, but
/// that failure is a gap in the audit log and must be logged, never dropped.
#[tokio::test]
async fn a_share_refusal_audit_append_failure_is_logged() {
    let logs = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::ERROR);
    let _logging = logs.start();
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let (_context, session, _events, _dispatch) = context(&mut harness);
    // A timestamp past SQLite's INTEGER range is refused by the append.
    let event = crate::store::AuditEvent {
        ts_unix_ms: u64::MAX,
        peer_fingerprint: session.peer.public_key.fingerprint(),
        incarnation: share_id(1),
        seq: 0,
        module: "messages".into(),
        tool: "messages.send".into(),
        decision: "refused".into(),
        outcome: Some("error".into()),
        duration_ms: Some(0),
        detail: None,
    };
    crate::runtime::share_serving::append_refusal_audit(
        Arc::clone(&session.shared.store),
        &session.peer,
        event,
        "fed_busy",
    )
    .await;
    let text = logs.text();
    assert!(
        text.contains("share refusal audit append failed"),
        "the refused append was not logged: {text:?}"
    );
    drop(session);
    harness.cleanup();
}

/// The share sheet of a phone that has no access list. Its calls are allowed by
/// what the running modules declare for phones, and the route is checked by a
/// scripted daemon that answers like the real one.
mod share_sheet {
    use super::*;
    use crate::{
        android_proof::fixture::{list_json, passed, SERIAL},
        subc::{
            scripted_daemon::{self, ScriptedDaemon},
            CatalogDrainOffers, ModulePhoneDeclaration, PhoneAudience, PhoneOperation,
            PhoneOperationSurface,
        },
    };
    use fed_core::app_attest::{AttestedKey, Environment};
    use serde_json::{json, Value};
    use std::sync::atomic::AtomicU64;
    use subc_protocol::FrameType;

    const CHAT: &str = "occipital";
    const ROOMS: &str = "prefrontal";
    const SEND: &str = "session.enqueue_user_message";
    const CHUNK: &str = "upload.chunk";
    /// Declared for phones, but nothing a share sheet does.
    const NOT_SHAREABLE: &str = "session.delete";

    /// What the daemon lists: both modules, run by the process `spawn`.
    #[derive(Clone)]
    struct Modules {
        generation: u64,
        /// `None` while the modules restart.
        spawn: Option<u64>,
        digest: char,
        declared: Vec<(&'static str, &'static str)>,
        /// A module that the daemon starts for the first time.
        first_start: bool,
    }

    impl Modules {
        fn running(spawn: u64) -> Self {
            Self {
                generation: spawn,
                spawn: Some(spawn),
                digest: 'b',
                declared: fed_core::profile::PHONE_SHARE_OPERATIONS
                    .iter()
                    .copied()
                    .chain([(CHAT, NOT_SHAREABLE)])
                    .collect(),
                first_start: false,
            }
        }

        fn declarations(
            &self,
            spawn: Option<u64>,
        ) -> Arc<BTreeMap<String, ModulePhoneDeclaration>> {
            let audiences: BTreeSet<_> = [
                PhoneAudience::Phone,
                PhoneAudience::Simulator,
                PhoneAudience::App,
            ]
            .into();
            Arc::new(
                [CHAT, ROOMS]
                    .into_iter()
                    .map(|module| {
                        let operations = self
                            .declared
                            .iter()
                            .filter(|(owner, _)| spawn.is_some() && *owner == module)
                            .map(|(_, name)| {
                                (
                                    (PhoneOperationSurface::Management, (*name).to_owned()),
                                    PhoneOperation {
                                        audiences: audiences.clone(),
                                        ..Default::default()
                                    },
                                )
                            })
                            .collect();
                        let declaration = ModulePhoneDeclaration {
                            operations,
                            module_name: module.into(),
                            management_descriptions: Default::default(),
                            incarnation: spawn.map(|_| "daemon".into()),
                            spawn,
                            effective_digest: spawn.map(|_| self.digest.to_string().repeat(64)),
                            unread: false,
                        };
                        (module.to_owned(), declaration)
                    })
                    .collect(),
            )
        }

        fn catalog(&self) -> LocalCatalog {
            let modules = [CHAT, ROOMS]
                .into_iter()
                .map(|module| {
                    let operations = fed_core::profile::PHONE_SHARE_OPERATIONS
                        .iter()
                        .chain(&[(CHAT, NOT_SHAREABLE)])
                        .filter(|(owner, _)| *owner == module)
                        .map(|(_, name)| (*name).to_owned())
                        .collect();
                    let mut local = sender_local_module(module.into(), vec![], operations);
                    if module == CHAT {
                        local.operation_payload.insert(CHUNK.into(), 64);
                    }
                    local
                })
                .collect();
            let mut catalog = sender_local_catalog(self.generation, modules);
            catalog.phone_declarations = self.declarations(self.spawn);
            if self.spawn.is_none() {
                // The declarations of the process that ran before.
                let before = (!self.first_start).then_some(7);
                catalog.drain_offers = Some(CatalogDrainOffers {
                    sharing: Default::default(),
                    phone_declarations: self.declarations(before),
                    modules: Arc::new([CHAT.to_owned(), ROOMS.to_owned()].into()),
                });
            }
            catalog
        }
    }

    /// What reached a module, and in which process.
    #[derive(Clone)]
    struct Received {
        spawn: u64,
        identity: subc_protocol::BindIdentity,
        method: String,
        framed: bool,
    }

    /// Answer the consumer as the daemon does. The process that runs now is
    /// `running`, which the catalog of this computer may not know yet.
    async fn serve_modules(
        mut daemon: ScriptedDaemon,
        running: Arc<AtomicU64>,
        received: Arc<StdMutex<Vec<Received>>>,
    ) {
        let mut routes = HashMap::new();
        let mut channel = scripted_daemon::FIRST_ROUTE_CHANNEL;
        loop {
            // Longer than any test moves its clock.
            let limit = Duration::from_secs(3600);
            let frame = daemon.next_of_within(FrameType::Request, limit).await;
            let answer = |ty, body: Value| {
                scripted_daemon::reply(
                    ty,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    serde_json::to_vec(&body).unwrap(),
                )
            };
            if frame.header.channel != 0 {
                let (spawn, identity) = &routes[&frame.header.channel];
                let framed = frame.header.flags.is_binary();
                let head: Value = if framed {
                    subc_protocol::framed_body::decode(&frame.body).unwrap().0
                } else {
                    serde_json::from_slice(&frame.body).unwrap()
                };
                let method = head["method"].as_str().unwrap().to_owned();
                received.lock().unwrap().push(Received {
                    spawn: *spawn,
                    identity: subc_protocol::BindIdentity::clone(identity),
                    method: method.clone(),
                    framed,
                });
                daemon.send(answer(FrameType::Response, json!({"done": method})));
                continue;
            }
            let open: Value = serde_json::from_slice(&frame.body).unwrap();
            let spawn = running.load(Ordering::SeqCst);
            if open["expect_target"].is_object() && open["expect_target"]["spawn"] != spawn {
                daemon.send(answer(
                    FrameType::Error,
                    json!({"code": "target_changed", "message": "spawn changed"}),
                ));
                continue;
            }
            let identity = serde_json::from_value(open["identity"].clone()).unwrap();
            routes.insert(channel, (spawn, identity));
            daemon.send(answer(
                FrameType::Response,
                json!({"op": "route.open", "route_channel": channel,
                    "route_epoch": scripted_daemon::ROUTE_EPOCH,
                    "target": {"kind": "spawn", "spawn": spawn, "incarnation": "daemon",
                        "first_party": false, "authority_epoch": 1,
                        "approved_declarations_digest": "0".repeat(64),
                        "effective_declarations_digest": "b".repeat(64)}}),
            ));
            channel += 1;
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Proof {
        None,
        AppAttest,
        /// An App Attest key of a development build.
        Development,
        Android,
        /// Accepted once, then on Google's list of withdrawn keys.
        AndroidWithdrawn,
        /// Not decided, because the list was never loaded.
        AndroidWaiting,
    }

    struct ShareSheet {
        harness: Harness,
        session: PeerSession,
        _events: mpsc::Receiver<SessionEvent>,
        context: SessionPreparation,
        modules: tokio::task::JoinHandle<()>,
        running: Arc<AtomicU64>,
        received: Arc<StdMutex<Vec<Received>>>,
        next_id: u64,
        edits: u64,
    }

    impl ShareSheet {
        async fn new(class: DeviceClass, proof: Proof) -> Self {
            Self::with_daemon(class, proof, true).await
        }

        async fn with_daemon(class: DeviceClass, proof: Proof, target_pins: bool) -> Self {
            let (dispatch, daemon) =
                scripted_daemon::start_with_pin_capability("share-sheet", false, target_pins).await;
            let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
            let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
            entry.device_class = Some(class);
            harness.commit_access_fixture_roster(entry);
            let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
            let (session, events, _, link) =
                harness.peer_session_with_dispatch(None, None, &[], catalog, dispatch);
            let context = SessionPreparation {
                shared: Arc::clone(&session.shared),
                peer: Arc::clone(&session.peer),
                admission: Arc::clone(&session.link.admission),
                execution_budget: Arc::clone(&link.execution_budget),
                share_slot: Arc::clone(&link.share_slot),
                before_hello: Arc::new(StdMutex::new(None)),
            };
            let running = Arc::new(AtomicU64::new(7));
            let received = Arc::new(StdMutex::new(Vec::new()));
            let modules = tokio::spawn(serve_modules(
                daemon,
                Arc::clone(&running),
                Arc::clone(&received),
            ));
            let sheet = Self {
                harness,
                session,
                _events: events,
                context,
                modules,
                running,
                received,
                next_id: 0,
                edits: 0,
            };
            sheet.prove(proof);
            sheet.publish_pairing();
            sheet.publish(&Modules::running(7)).await;
            sheet
        }

        fn prove(&self, proof: Proof) {
            let (store, peer) = (&self.harness.store, self.harness.peer_public);
            let app_attest = |environment| AttestedKey {
                public_key: [4; 65],
                counter: 0,
                environment,
            };
            let now = unix_now_ms();
            match proof {
                Proof::None => {
                    assert!(store.roster_set_attestation(peer, None).unwrap());
                }
                Proof::AppAttest | Proof::Development => {
                    let key = app_attest(if proof == Proof::AppAttest {
                        Environment::Production
                    } else {
                        Environment::Development
                    });
                    assert!(store.roster_set_attestation(peer, Some(&key)).unwrap());
                }
                Proof::Android | Proof::AndroidWithdrawn => {
                    store.android_put_list_for_test(now, &["b2"]);
                    store.android_record_for_test(peer, &passed(now));
                    if proof == Proof::AndroidWithdrawn {
                        self.withdraw();
                    }
                }
                Proof::AndroidWaiting => {
                    store.android_record_for_test(peer, &passed(now));
                }
            }
        }

        /// Google lists the key of the phone's proof as withdrawn.
        fn withdraw(&self) {
            let changes = self
                .harness
                .store
                .android_install_list_for_test(&list_json(&[SERIAL]), unix_now_ms())
                .unwrap();
            assert_eq!(changes.len(), 1);
        }

        /// Bring the running service in line with the stored pairing.
        fn publish_pairing(&self) {
            let (store, peer) = (&self.harness.store, self.harness.peer_public);
            let entry = store.roster_entry(peer).unwrap().unwrap();
            assert!(self.harness.admission.publish_roster_entry(entry));
            self.session
                .shared
                .sharing
                .register(store, peer, &self.harness.admission)
                .unwrap();
        }

        /// Pair the same phone key again, without a proof.
        fn store_new_pairing(&self) {
            let peer = self.harness.peer_public;
            let version = self
                .harness
                .store
                .roster_entry(peer)
                .unwrap()
                .unwrap()
                .roster_version;
            assert!(crate::store::roster_cli_compare_and_grant(
                &self.harness.root.join("store.db"),
                &peer.to_hex(),
                None,
                version,
            )
            .unwrap());
        }

        async fn publish(&self, modules: &Modules) {
            super::super::super::catalog::publish_catalog_if_changed(
                &self.session.shared,
                modules.catalog(),
            )
            .await
            .unwrap();
        }

        /// Turn an operation on or off on the device's access screen.
        fn switch(&mut self, module: &str, name: &str, enabled: bool) {
            self.edits += 1;
            let peer = self.harness.peer_public;
            let store = &self.harness.store;
            let choices = store.device_access_choices(peer).unwrap().unwrap();
            let choice = serde_json::from_value(json!({"change": {"module": module,
                "surface": "management", "name": name, "enabled": enabled}}))
            .unwrap();
            self.session
                .shared
                .sharing
                .edit_device_access(
                    store,
                    peer,
                    &choices,
                    &format!("edit-{}", self.edits),
                    |_, _| {
                        Some((
                            crate::store::DeviceAccessEdit::Append(vec![choice]),
                            b"{}".to_vec(),
                        ))
                    },
                )
                .unwrap();
        }

        /// Put operations on the phone's access list for share connections.
        fn list(&self, operations: &[(&str, &str)]) {
            let entries: Vec<_> = operations
                .iter()
                .map(|(module, operation)| ExposeEntry::Operation {
                    module: (*module).into(),
                    operation: (*operation).into(),
                })
                .collect();
            let mut state = self.harness.admission.lock_state();
            state.static_expose = entries.clone().into();
            state.share_operations = entries.into();
        }

        async fn phone(&self) -> Phone {
            let mut phone = Phone::open_with_stream(
                &self.context,
                &self.harness.phone_keypair,
                false,
                Some("share"),
                &HelloAnnouncement::default(),
                &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SHARE_V2],
                |stream, ours| {
                    // The computer gives up on a phone that is silent for three
                    // intervals. This is longer than any test moves its clock.
                    ours.keepalive_interval_ms = 60_000;
                    Box::new(stream)
                },
            )
            .await;
            phone.ready().await;
            phone
        }

        fn id(&mut self) -> String {
            self.next_id += 1;
            share_id(self.next_id)
        }

        async fn call(&mut self, phone: &mut Phone, module: &str, method: &str) -> FedFrame {
            let id = self.id();
            call(phone, &id, module, method).await
        }

        /// Send a call and hold it between its admission and its last check
        /// while `change` happens. Returns the answer.
        async fn call_during(
            &mut self,
            phone: &mut Phone,
            id: &str,
            change: impl AsyncFnOnce(&mut Self),
        ) -> FedFrame {
            let (entered, reached) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            *self.harness.admission.before_final_start.lock().unwrap() = Some((entered, wait));
            send(phone, id, CHAT, SEND).await;
            timeout(Duration::from_secs(30), reached)
                .await
                .expect("the call is admitted")
                .unwrap();
            change(self).await;
            release.send(()).unwrap();
            phone.next().await
        }

        fn received(&self) -> Vec<Received> {
            self.received.lock().unwrap().clone()
        }

        fn finish(self) {
            self.modules.abort();
            drop(self.session);
            self.harness.cleanup();
        }
    }

    async fn send(phone: &mut Phone, id: &str, module: &str, method: &str) {
        phone
            .send(
                &share_call_header(id, module).unwrap(),
                &serde_json::to_vec(&json!({"method": method, "params": {}})).unwrap(),
            )
            .await;
    }

    async fn call(phone: &mut Phone, id: &str, module: &str, method: &str) -> FedFrame {
        send(phone, id, module, method).await;
        phone.next().await
    }

    fn answered(frame: &FedFrame, method: &str) {
        assert!(
            matches!(
                frame.header,
                FedHeader::ShareResult {
                    kind: ShareResultKind::Response,
                    never_ran: false,
                    ..
                }
            ),
            "{method}: {frame:?}"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.body).unwrap(),
            json!({"done": method})
        );
    }

    /// A refusal that a later attempt can't change by itself.
    fn not_allowed(frame: &FedFrame, why: &str) {
        let code = serde_json::from_slice::<Value>(&frame.body).unwrap()["code"].clone();
        assert!(
            matches!(
                frame.header,
                FedHeader::ShareResult {
                    kind: ShareResultKind::Error,
                    never_ran: true,
                    ..
                }
            ) && (code == "fed_not_exposed" || code == "fed_unknown_module"),
            "{why}: {frame:?}"
        );
    }

    #[tokio::test]
    async fn a_proven_phone_without_a_list_uploads_and_sends() {
        for (proof, target_pins) in [
            (Proof::AppAttest, true),
            (Proof::Android, true),
            // A daemon that can't pin still names the process it opened.
            (Proof::AppAttest, false),
        ] {
            let mut sheet = ShareSheet::with_daemon(DeviceClass::Phone, proof, target_pins).await;
            let mut phone = sheet.phone().await;
            let mut expected = Vec::new();
            for (module, method) in fed_core::profile::PHONE_SHARE_OPERATIONS {
                expected.push(((*method).to_owned(), *method == CHUNK));
                let reply = if *method == CHUNK {
                    let body = subc_protocol::framed_body::encode(
                        &json!({"method": method, "params": {}}),
                        &[0, 255, 7],
                    )
                    .unwrap();
                    let id = sheet.id();
                    share_v2_send_to_module(&mut phone, &id, module, &body).await
                } else {
                    sheet.call(&mut phone, module, method).await
                };
                answered(&reply, method);
            }
            let received = sheet.received();
            let calls: Vec<_> = received
                .iter()
                .map(|call| (call.method.clone(), call.framed))
                .collect();
            assert_eq!(calls, expected);
            for call in received {
                assert_eq!(call.spawn, 7);
                assert_eq!(
                    call.identity.harness,
                    format!("fed-phone:{}", sheet.harness.peer_public.fingerprint())
                );
                assert_eq!(
                    call.identity.build_class, None,
                    "a share route carries no mark"
                );
            }
            sheet.finish();
        }
    }

    #[tokio::test]
    async fn only_a_phone_whose_pairing_proved_the_genuine_app_needs_no_list() {
        for (class, proof) in [
            (DeviceClass::Phone, Proof::None),
            (DeviceClass::Phone, Proof::Development),
            (DeviceClass::Phone, Proof::AndroidWithdrawn),
            (DeviceClass::Sim, Proof::AppAttest),
            (DeviceClass::App, Proof::AppAttest),
            (DeviceClass::Computer, Proof::AppAttest),
        ] {
            let mut sheet = ShareSheet::new(class, proof).await;
            let mut phone = sheet.phone().await;
            let reply = sheet.call(&mut phone, CHAT, SEND).await;
            not_allowed(&reply, &format!("{class:?} with {proof:?}"));
            assert!(sheet.received().is_empty());
            sheet.finish();
        }
    }

    /// Google's list can come any moment, so this isn't a no.
    #[tokio::test]
    async fn a_proof_that_waits_for_the_list_allows_nothing_yet() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AndroidWaiting).await;
        let mut phone = sheet.phone().await;
        let id = sheet.id();
        error(
            &call(&mut phone, &id, CHAT, SEND).await,
            "fed_not_ready",
            true,
        );
        not_allowed(
            &sheet.call(&mut phone, CHAT, NOT_SHAREABLE).await,
            "waiting doesn't widen the fixed list",
        );
        sheet.switch(CHAT, SEND, false);
        not_allowed(&sheet.call(&mut phone, CHAT, SEND).await, "switched off");
        sheet.switch(CHAT, SEND, true);
        assert!(sheet.received().is_empty());
        sheet.prove(Proof::Android);
        answered(&call(&mut phone, &id, CHAT, SEND).await, SEND);
        sheet.finish();
    }

    #[tokio::test]
    async fn the_proof_of_an_earlier_pairing_does_not_count() {
        for proof in [Proof::AppAttest, Proof::Android] {
            let mut sheet = ShareSheet::new(DeviceClass::Phone, proof).await;
            sheet.store_new_pairing();
            sheet.publish_pairing();
            let mut phone = sheet.phone().await;
            not_allowed(&sheet.call(&mut phone, CHAT, SEND).await, "paired again");
            assert!(sheet.received().is_empty());
            // The new pairing's own proof counts again.
            sheet.prove(proof);
            answered(&sheet.call(&mut phone, CHAT, SEND).await, SEND);
            sheet.finish();
        }
    }

    /// Between storing a new pairing and publishing it, the person's choices in
    /// memory are still those for the pairing before.
    #[tokio::test]
    async fn a_new_pairing_waits_until_its_choices_are_loaded() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
        sheet.store_new_pairing();
        sheet.prove(Proof::AppAttest);
        let mut phone = sheet.phone().await;
        error(
            &sheet.call(&mut phone, CHAT, SEND).await,
            "fed_not_ready",
            true,
        );
        sheet.publish_pairing();
        answered(&sheet.call(&mut phone, CHAT, SEND).await, SEND);
        sheet.finish();
    }

    #[tokio::test]
    async fn an_unreadable_proof_never_allows_a_call() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
        let mut phone = sheet.phone().await;
        let db = rusqlite::Connection::open(sheet.harness.root.join("store.db")).unwrap();
        db.execute_batch(
            "PRAGMA ignore_check_constraints = 1; UPDATE roster SET attest_public_key = x'04';",
        )
        .unwrap();
        error(
            &sheet.call(&mut phone, CHAT, SEND).await,
            "fed_not_ready",
            true,
        );
        assert!(sheet.received().is_empty());
        sheet.finish();
    }

    #[tokio::test]
    async fn only_operations_that_are_both_fixed_and_declared_are_allowed() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
        let mut phone = sheet.phone().await;
        not_allowed(
            &sheet.call(&mut phone, CHAT, NOT_SHAREABLE).await,
            "declared, but not for the share sheet",
        );
        // The fixed list names an operation together with its module.
        not_allowed(&sheet.call(&mut phone, ROOMS, SEND).await, "another module");
        let mut modules = Modules::running(7);
        modules.generation = 8;
        modules.declared.retain(|(_, name)| *name != SEND);
        sheet.publish(&modules).await;
        not_allowed(&sheet.call(&mut phone, CHAT, SEND).await, "not declared");
        assert!(sheet.received().is_empty());
        answered(
            &sheet.call(&mut phone, ROOMS, "rooms.post").await,
            "rooms.post",
        );
        sheet.finish();
    }

    #[tokio::test]
    async fn a_switch_that_is_off_stops_both_ways_and_a_replay_keeps_its_answer() {
        for listed in [false, true] {
            let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
            if listed {
                sheet.list(&[(CHAT, SEND)]);
            }
            let mut phone = sheet.phone().await;
            let id = sheet.id();
            let first = call(&mut phone, &id, CHAT, SEND).await;
            answered(&first, SEND);
            sheet.switch(CHAT, SEND, false);
            not_allowed(&sheet.call(&mut phone, CHAT, SEND).await, "switched off");
            let replay = call(&mut phone, &id, CHAT, SEND).await;
            assert_eq!((replay.header, replay.body), (first.header, first.body));
            assert_eq!(sheet.received().len(), 1);
            sheet.switch(CHAT, SEND, true);
            answered(&sheet.call(&mut phone, CHAT, SEND).await, SEND);
            sheet.finish();
        }
    }

    #[tokio::test]
    async fn a_restart_after_admission_is_retryable_and_the_new_process_gets_nothing() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
        let mut phone = sheet.phone().await;
        let id = sheet.id();
        let restarting = Modules {
            generation: 8,
            spawn: None,
            ..Modules::running(7)
        };
        let reply = sheet
            .call_during(&mut phone, &id, async |sheet| {
                sheet.publish(&restarting).await
            })
            .await;
        error(&reply, "fed_not_ready", true);
        sheet.publish(&Modules::running(9)).await;
        sheet.running.store(9, Ordering::SeqCst);
        // A whole restart between the two checks.
        let reply = sheet
            .call_during(&mut phone, &id, async |sheet| {
                sheet.publish(&Modules::running(10)).await;
                sheet.running.store(10, Ordering::SeqCst);
            })
            .await;
        error(&reply, "fed_not_ready", true);
        // A restart that only the daemon knows of yet.
        sheet.running.store(11, Ordering::SeqCst);
        error(
            &call(&mut phone, &id, CHAT, SEND).await,
            "fed_not_ready",
            true,
        );
        assert!(sheet.received().is_empty(), "no new process got the call");
        // The same id runs once the computer has read the new catalog.
        sheet.publish(&Modules::running(11)).await;
        answered(&call(&mut phone, &id, CHAT, SEND).await, SEND);
        assert_eq!(
            sheet
                .received()
                .iter()
                .map(|call| call.spawn)
                .collect::<Vec<_>>(),
            [11]
        );
        sheet.finish();
    }

    /// A daemon without pins opens a route to whatever process runs. The route
    /// names that process, and the call is not sent on it.
    #[tokio::test]
    async fn an_unpinned_route_to_another_process_gets_nothing() {
        let mut sheet = ShareSheet::with_daemon(DeviceClass::Phone, Proof::AppAttest, false).await;
        let mut phone = sheet.phone().await;
        sheet.running.store(8, Ordering::SeqCst);
        error(
            &sheet.call(&mut phone, CHAT, SEND).await,
            "fed_not_ready",
            true,
        );
        assert!(sheet.received().is_empty());
        sheet.finish();
    }

    #[tokio::test]
    async fn a_module_that_is_not_back_yet_is_not_a_refusal() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
        let mut phone = sheet.phone().await;
        for first_start in [false, true] {
            let restarting = Modules {
                generation: 8 + u64::from(first_start),
                spawn: None,
                first_start,
                ..Modules::running(7)
            };
            sheet.publish(&restarting).await;
            error(
                &sheet.call(&mut phone, CHAT, SEND).await,
                "fed_not_ready",
                true,
            );
            not_allowed(
                &sheet.call(&mut phone, CHAT, NOT_SHAREABLE).await,
                "a restart doesn't widen the fixed list",
            );
        }
        // Before the first read of the catalog, nobody knows the declarations.
        sheet.session.shared.catalog_tx.send_replace(None);
        error(
            &sheet.call(&mut phone, CHAT, SEND).await,
            "fed_not_ready",
            true,
        );
        assert!(sheet.received().is_empty());
        sheet.finish();

        // An operation that was switched off before the restart stays refused.
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
        let mut phone = sheet.phone().await;
        sheet.switch(CHAT, SEND, false);
        let restarting = Modules {
            generation: 8,
            spawn: None,
            ..Modules::running(7)
        };
        sheet.publish(&restarting).await;
        not_allowed(
            &sheet.call(&mut phone, CHAT, SEND).await,
            "off before the restart",
        );
        // A phone without a proof hears no either way.
        sheet.switch(CHAT, SEND, true);
        sheet.prove(Proof::None);
        not_allowed(&sheet.call(&mut phone, CHAT, SEND).await, "no proof");
        sheet.finish();
    }

    #[tokio::test]
    async fn choices_that_are_not_loaded_yet_are_not_a_refusal() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
        let mut phone = sheet.phone().await;
        sheet.harness.admission.lock_state().device_access = None;
        error(
            &sheet.call(&mut phone, CHAT, SEND).await,
            "fed_not_ready",
            true,
        );
        assert!(sheet.received().is_empty());
        sheet.finish();
    }

    #[tokio::test]
    async fn whatever_ends_the_permission_after_admission_stops_the_call() {
        #[derive(Debug, Clone, Copy)]
        enum Change {
            Withdrawn,
            PairedAgain,
            PairedAgainWithProof,
            Unpaired,
            SwitchedOff,
            SwitchedOffAndOn,
            NewDeclaration,
            DeclarationGone,
        }
        for (change, code) in [
            (Change::Withdrawn, "fed_not_exposed"),
            (Change::PairedAgain, "fed_not_exposed"),
            (Change::PairedAgainWithProof, "fed_not_ready"),
            (Change::Unpaired, "fed_not_exposed"),
            (Change::SwitchedOff, "fed_not_exposed"),
            (Change::SwitchedOffAndOn, "fed_not_ready"),
            (Change::NewDeclaration, "fed_not_ready"),
            (Change::DeclarationGone, "fed_not_exposed"),
        ] {
            let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::Android).await;
            let mut phone = sheet.phone().await;
            let id = sheet.id();
            let reply = sheet
                .call_during(&mut phone, &id, async |sheet| match change {
                    Change::Withdrawn => sheet.withdraw(),
                    Change::PairedAgain | Change::PairedAgainWithProof => {
                        sheet.store_new_pairing();
                        if matches!(change, Change::PairedAgainWithProof) {
                            sheet.prove(Proof::Android);
                        }
                        sheet.publish_pairing();
                    }
                    Change::Unpaired => {
                        let mut entry = sheet.harness.admission.roster_entry().unwrap();
                        entry.provenance = Provenance::Local(LocalTrust::Revoked);
                        sheet.harness.admission.lock_state().roster_entry = Some(entry);
                    }
                    Change::SwitchedOff => sheet.switch(CHAT, SEND, false),
                    Change::SwitchedOffAndOn => {
                        sheet.switch(CHAT, SEND, false);
                        sheet.switch(CHAT, SEND, true);
                    }
                    Change::NewDeclaration | Change::DeclarationGone => {
                        let mut modules = Modules {
                            generation: 8,
                            digest: 'c',
                            ..Modules::running(7)
                        };
                        if matches!(change, Change::DeclarationGone) {
                            modules.declared.retain(|(_, name)| *name != SEND);
                        }
                        sheet.publish(&modules).await;
                    }
                })
                .await;
            let answer: Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(answer["code"], code, "{change:?}: {reply:?}");
            error(&reply, code, true);
            assert!(sheet.received().is_empty(), "{change:?}");
            sheet.finish();
        }
    }

    /// The check after admission is over, but the call still waits for its turn
    /// or its route.
    #[tokio::test]
    async fn whatever_ends_the_permission_before_the_call_is_sent_stops_it() {
        for (listed, withdrawn, code) in [
            (false, true, "fed_not_ready"),
            (false, false, "fed_not_exposed"),
            (true, false, "fed_not_exposed"),
        ] {
            let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::Android).await;
            if listed {
                sheet.list(&[(CHAT, SEND)]);
            }
            let gate = sheet.session.shared.dispatch.gate_dispatches();
            let mut phone = sheet.phone().await;
            let id = sheet.id();
            send(&mut phone, &id, CHAT, SEND).await;
            dispatched(&sheet.session.shared.dispatch, 1).await;
            if withdrawn {
                sheet.withdraw();
                sheet
                    .harness
                    .store
                    .management_signals
                    .android_proofs()
                    .state_changed(sheet.harness.peer_public);
            } else {
                sheet.switch(CHAT, SEND, false);
            }
            gate.add_permits(1);
            error(&phone.next().await, code, true);
            assert!(sheet.received().is_empty(), "listed: {listed}");
            sheet.finish();
        }
    }

    /// A call that never got its turn or its route in time was not sent, so the
    /// phone may send it again under the same id.
    #[tokio::test]
    async fn a_call_that_only_waited_can_be_sent_again() {
        for listed in [false, true] {
            let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
            if listed {
                sheet.list(&[(CHAT, SEND)]);
            }
            let gate = sheet.session.shared.dispatch.gate_dispatches();
            let mut phone = sheet.phone().await;
            let id = sheet.id();
            send(&mut phone, &id, CHAT, SEND).await;
            dispatched(&sheet.session.shared.dispatch, 1).await;
            // The paused clock moves by itself, but never while a store call runs. A
            // jump could overtake the check that the session makes each second, and
            // the session would end as if the store hung.
            tokio::time::pause();
            tokio::time::sleep(SHARE_DISPATCH_BOUND + Duration::from_secs(1)).await;
            tokio::time::resume();
            error(&phone.next().await, "fed_not_ready", true);
            assert_eq!(stored_share(&sheet.harness.root, &id).0, "not_run");
            gate.add_permits(2);
            answered(&call(&mut phone, &id, CHAT, SEND).await, SEND);
            assert_eq!(sheet.received().len(), 1, "listed: {listed}");
            sheet.finish();
        }
    }

    /// An attempt from a connection that was replaced can still reach the
    /// record, so until it ends nobody can say that the id never ran.
    #[tokio::test]
    async fn an_older_attempt_on_its_way_keeps_a_refusal_open() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::AppAttest).await;
        let mut phone = sheet.phone().await;
        let (id, other) = (sheet.id(), sheet.id());
        let store = Arc::clone(&sheet.harness.store);
        let older = store.share_attempt(sheet.harness.peer_public.fingerprint(), &id);
        sheet.switch(CHAT, SEND, false);
        let reply = call(&mut phone, &id, CHAT, SEND).await;
        assert!(
            matches!(
                reply.header,
                FedHeader::ShareResult {
                    kind: ShareResultKind::InProgress,
                    never_ran: false,
                    ..
                }
            ),
            "{reply:?}"
        );
        not_allowed(&call(&mut phone, &other, CHAT, SEND).await, "another id");
        drop(older);
        not_allowed(
            &call(&mut phone, &id, CHAT, SEND).await,
            "nothing on its way",
        );
        sheet.finish();
    }

    #[tokio::test]
    async fn a_phone_with_a_list_needs_neither_a_proof_nor_a_declaration() {
        let mut sheet = ShareSheet::new(DeviceClass::Phone, Proof::None).await;
        sheet.list(&[(CHAT, NOT_SHAREABLE), (CHAT, SEND)]);
        let mut modules = Modules::running(7);
        modules.generation = 8;
        modules.declared.clear();
        sheet.publish(&modules).await;
        let mut phone = sheet.phone().await;
        for method in [NOT_SHAREABLE, SEND] {
            answered(&sheet.call(&mut phone, CHAT, method).await, method);
        }
        not_allowed(
            &sheet.call(&mut phone, CHAT, "upload.begin").await,
            "not listed",
        );
        // Its calls are not tied to a process, so they follow a restart.
        sheet.running.store(8, Ordering::SeqCst);
        let id = sheet.id();
        answered(
            &sheet.call_during(&mut phone, &id, async |_| {}).await,
            SEND,
        );
        sheet.finish();
    }
}
