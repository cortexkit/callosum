#![forbid(unsafe_code)]

pub(crate) mod app_stdio;
mod fixture;

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use cortexkit_fed_client::{
    control::RegistryUpdateView,
    remote_pairing::{
        BatchHandle, BatchHooks, PairingDetails, PairingHooks, PairingRecord, PairingState,
        PairingTarget, RemotePairing, RemotePairingStore,
    },
    ChangeOrder, ClientCoordinator, ClientStore, LeafDialConfig, LeafSessionError, OriginCallError,
    OriginRequest, OriginSession, ReconnectingSession, SendLogState, Terminal, Watch, WatchError,
};
use fed_app_stdio::MemoryStore;
use fed_core::{
    frame::{CallFrameKind, CallSurface, EffectRef},
    identity::{DeviceKeypair, PublicKey},
    rdv::RegistryRow,
    remote_pair::{Class, Decision},
};
use fed_module::{
    remote_pairing_batch::{OFFER_ACCEPT, OFFER_REPORT, OFFER_WATCH},
    REMOTE_PAIRING_CONFIRM_OPERATION, REMOTE_PAIRING_OPEN_OPERATION,
    REMOTE_PAIRING_PERMISSION_SET_OPERATION, REMOTE_PAIRING_WATCH_OPERATION,
};
use futures_util::StreamExt;
use serde_json::{json, Value};
use subc_client_rs::{CallError, ConsumerOptions, SubcConsumer, SubscribeOptions};
use subc_protocol::{manifest::ExecutionMode, BindIdentity, RouteTarget};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

use super::remote_pairing::{call, seed_registry, start_computer, start_computer_with_modules};
use crate::common::{
    ckdev_binary,
    forwarded_provider::{wait_pinned, Driver, LeafProbe as Probe, ProviderLink, LEAF as MODULE},
    modeflip,
};
use fixture::Carrier;

const WAIT: Duration = Duration::from_secs(30);
const CALL_MS: u64 = 30_000;
const READ: &[u8] = br#"{"method":"read","params":{}}"#;
const WATCH_EVENT: &[u8] = br#"{"event":"daemon-watch"}"#;
const MUTATION_BODY: &[u8] = b"mode-flip-ok";

type Leaf = ClientCoordinator<MemoryStore>;

pub(super) struct BatchLeaf {
    leaf: Arc<Leaf>,
    store: Arc<MemoryStore>,
    pairing: RemotePairing<MemoryStore>,
    session: OriginSession,
}

impl BatchLeaf {
    const ACCOUNT: &str = "reference-leaf-account";

    pub(super) async fn connect(
        device: Arc<DeviceKeypair>,
        confirmer: PublicKey,
        confirmer_addr: String,
        target: RegistryRow,
    ) -> Self {
        let store = Arc::new(MemoryStore::new());
        store.pin_peer(confirmer).unwrap();
        store
            .apply_registry_view(
                Self::ACCOUNT,
                RegistryUpdateView::Snapshot {
                    server_seq: 1,
                    rows: vec![target],
                    retained: Default::default(),
                },
            )
            .unwrap();
        let leaf = Arc::new(Leaf::new(store.clone()));
        let mut config = LeafDialConfig::new(device.clone(), "Reference phone".into(), confirmer);
        config.direct = vec![confirmer_addr].into();
        let session = timeout(WAIT, leaf.dial_leaf(&config))
            .await
            .expect("reference leaf dial stalled")
            .unwrap();
        timeout(WAIT, async {
            let mut after = None;
            loop {
                let catalog = session.wait_for_catalog_change(after).await.unwrap();
                if catalog.modules.iter().any(|module| {
                    module.module_id == "callosum"
                        && [OFFER_WATCH, OFFER_ACCEPT, OFFER_REPORT]
                            .iter()
                            .all(|name| module.operations.iter().any(|op| &op.name == name))
                }) {
                    break;
                }
                after = Some(catalog.generation);
            }
        })
        .await
        .expect("live Callosum catalog never advertised the batch operations");
        let pairing = RemotePairing::new(leaf.clone(), device, None, Arc::new(NoBatchCodePrompt));
        Self {
            leaf,
            store,
            pairing,
            session,
        }
    }

    pub(super) fn run(&self, hooks: Arc<dyn BatchHooks>) -> BatchHandle {
        self.pairing
            .run_batch(
                self.session.clone(),
                Self::ACCOUNT.into(),
                Class::Phone,
                hooks,
            )
            .unwrap()
    }

    pub(super) fn pinned(&self, peer: PublicKey) -> bool {
        self.store.is_pinned(peer).unwrap()
    }

    pub(super) async fn shutdown(&self) {
        timeout(WAIT, self.leaf.shutdown()).await.unwrap();
    }
}

struct NoBatchCodePrompt;

#[async_trait::async_trait]
impl PairingHooks for NoBatchCodePrompt {
    async fn confirm(&self, _: PairingDetails) -> Decision {
        panic!("batch pairing must not show a comparison code")
    }
}

struct MatchCodes(Semaphore);

#[async_trait::async_trait]
impl PairingHooks for MatchCodes {
    async fn confirm(&self, details: PairingDetails) -> Decision {
        assert_eq!(details.class, Class::App);
        self.0.acquire().await.unwrap().forget();
        Decision::Confirm
    }
}

async fn wait_until(label: &str, mut ready: impl FnMut() -> bool) {
    timeout(WAIT, async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out awaiting {label}"));
}

#[allow(clippy::too_many_arguments)]
async fn pair_app(
    leaf: &Arc<Leaf>,
    store: &MemoryStore,
    device: Arc<DeviceKeypair>,
    config: &LeafDialConfig,
    t: &SubcConsumer,
    c: &SubcConsumer,
    confirmer: PublicKey,
    target_addr: SocketAddr,
) {
    assert_eq!(
        call(
            t,
            REMOTE_PAIRING_PERMISSION_SET_OPERATION,
            json!({"fingerprint":confirmer.fingerprint(), "phone":false, "app":true})
        )
        .await
        .unwrap(),
        json!({})
    );
    let attempt_id = loop {
        match call(c, REMOTE_PAIRING_OPEN_OPERATION, json!({
            "target":config.peer.fingerprint(), "device":device.public().fingerprint(), "class":"app"
        })).await {
            Ok(value) => break value["attempt_id"].as_str().unwrap().to_owned(),
            Err(CallError::Module(error)) if error.code == "fed_target_unavailable" => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("confirmer could not open the pairing window: {error:?}"),
        }
    };
    let mut events = c
        .subscribe(
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new("reference-leaf", "operator"),
            serde_json::to_vec(&json!({"method":REMOTE_PAIRING_WATCH_OPERATION, "params":{}}))
                .unwrap(),
            SubscribeOptions::default(),
        )
        .await
        .unwrap();
    loop {
        let value: Value = serde_json::from_slice(&events.events().recv().await.unwrap()).unwrap();
        assert_eq!(value["attempt_id"], attempt_id);
        match value["state"].as_str() {
            Some("connecting") => break,
            Some("open") => {}
            _ => panic!("confirmer did not open a usable window: {value}"),
        }
    }
    // Keep the leaf's ceremony connection queued until the ordinary dial check sees a
    // pending start, rather than racing the ceremony handshake.
    let gate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let codes = Arc::new(MatchCodes(Semaphore::new(0)));
    let pairing = RemotePairing::new(leaf.clone(), device.clone(), None, codes.clone());
    let attempt = pairing
        .start(
            PairingTarget {
                key: config.peer,
                name: "Target".into(),
                direct: vec![gate.local_addr().unwrap().to_string()],
                relay: false,
            },
            Class::App,
        )
        .await
        .unwrap();
    assert_eq!(
        store.pairing_record(config.peer).unwrap(),
        Some(PairingRecord::Pending(attempt.attempt_ref()))
    );
    assert!(!store.is_pinned(config.peer).unwrap());
    assert!(matches!(
        leaf.dial_leaf(config).await,
        Err(LeafSessionError::NotAdmitted)
    ));
    let _carrier = Carrier::accept(&gate, target_addr).await;
    let mut states = attempt.states();
    let state = states
        .wait_for(|state| !matches!(state, PairingState::Connecting))
        .await
        .unwrap()
        .clone();
    let PairingState::AwaitingConfirmation(details) = state else {
        panic!("D never computed a code: {state:?}")
    };
    let at_c: Value = serde_json::from_slice(&events.events().recv().await.unwrap()).unwrap();
    assert_eq!(at_c["attempt_id"], attempt_id);
    assert_eq!(at_c["state"], "code");
    assert_eq!(at_c["code"], details.code.render());
    codes.0.add_permits(1);
    assert_eq!(
        call(
            c,
            REMOTE_PAIRING_CONFIRM_OPERATION,
            json!({"attempt_id":attempt_id,"decision":"confirm"})
        )
        .await
        .unwrap(),
        json!({})
    );
    let state = states
        .wait_for(|state| {
            matches!(
                state,
                PairingState::Granted | PairingState::NotGranted { .. } | PairingState::Cancelled
            )
        })
        .await
        .unwrap()
        .clone();
    assert_eq!(state, PairingState::Granted);
    let terminal: Value = serde_json::from_slice(&events.events().recv().await.unwrap()).unwrap();
    assert_eq!(terminal["state"], "granted");
    assert!(store.is_pinned(config.peer).unwrap());
}

async fn ordinary_call(
    leaf: &Leaf,
    link: &ReconnectingSession<MemoryStore>,
) -> (OriginSession, Terminal) {
    timeout(WAIT, async {
        loop {
            let session = link.session().await.unwrap();
            match leaf
                .call_unary(
                    &session,
                    MODULE,
                    CallSurface::Management,
                    READ.to_vec(),
                    CALL_MS,
                )
                .await
            {
                Ok(terminal) => break (session, terminal),
                Err(OriginCallError::CatalogNotReady) => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(error) => panic!("ordinary call: {error:?}"),
            }
        }
    })
    .await
    .expect("serving catalog never became ready")
}

async fn watch_event(watch: &mut Watch) {
    assert_eq!(
        timeout(WAIT, watch.next())
            .await
            .expect("no daemon watch event")
            .unwrap()
            .unwrap(),
        WATCH_EVENT
    );
}

async fn watch_slot(session: &OriginSession) -> Result<Watch, WatchError> {
    session.open_watch(MODULE, "watch", b"{}".to_vec()).await
}

async fn drop_watch_holds_slot_until_target_end(
    session: &OriginSession,
    carrier: &Carrier,
    probe: &Probe,
) -> Vec<Watch> {
    let cap = fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS as usize;
    let mut watches = Vec::new();
    for _ in 0..cap {
        let mut watch = watch_slot(session).await.unwrap();
        watch_event(&mut watch).await;
        watches.push(watch);
    }
    assert!(matches!(watch_slot(session).await, Err(WatchError::Limit)));
    carrier.pass_downstream(false);
    drop(watches.pop().unwrap());
    wait_until("unsubscribe cancelling the real provider", || {
        probe.cancelled() == 1
    })
    .await;
    assert!(
        matches!(watch_slot(session).await, Err(WatchError::Limit)),
        "the target's end has not been forwarded yet"
    );
    carrier.pass_downstream(true);
    let mut replacement = timeout(WAIT, async {
        loop {
            match watch_slot(session).await {
                Ok(watch) => break watch,
                Err(WatchError::Limit) => tokio::time::sleep(Duration::from_millis(10)).await,
                Err(error) => panic!("replacement watch: {error:?}"),
            }
        }
    })
    .await
    .expect("the target's end did not free the watch slot");
    watch_event(&mut replacement).await;
    watches.push(replacement);
    assert_eq!(probe.opened(), cap + 1);
    watches
}

fn assert_response(terminal: &Terminal, binary: bool, body: &[u8]) {
    assert_eq!(
        terminal.kind,
        CallFrameKind::Response,
        "terminal: {terminal:?}"
    );
    assert_eq!(terminal.binary, binary);
    assert_eq!(terminal.body, body);
}

fn in_turn() -> ChangeOrder {
    ChangeOrder::InTurn(String::new())
}

fn mutation() -> OriginRequest {
    OriginRequest::Unary {
        surface: CallSurface::Tool,
        body: br#"{"name":"write","arguments":{}}"#.to_vec(),
    }
}

fn was_recorded_at_target(store: &rusqlite::Connection, leaf: &str, effect: &EffectRef) -> bool {
    use rusqlite::OptionalExtension;
    store
        .query_row(
            "SELECT outcome_kind, outcome_body FROM dedup_ledger
         WHERE peer_fp=?1 AND incarnation=?2 AND seq=?3 AND state='recorded'",
            rusqlite::params![leaf, effect.incarnation, i64::try_from(effect.seq).unwrap()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()
        .unwrap()
        .is_some_and(|(kind, body)| {
            assert_eq!(kind, "response");
            assert_eq!(body, MUTATION_BODY);
            true
        })
}

fn assert_not_replayed(store: &Path, leaf: &str, original: &EffectRef) {
    let decisions: Vec<_> = fed_module::store::audit_cli_rows(store)
        .unwrap()
        .into_iter()
        .filter(|row| {
            row.peer_fingerprint == leaf
                && row.incarnation == original.incarnation
                && row.seq == original.seq
                // Subscription IDs share the seq column but are not effect sequences.
                && !row.decision.starts_with("subscription_")
        })
        .map(|row| row.decision)
        .collect();
    // A second call frame for this effect reaches the dedup fast path rather
    // than the provider, but would still append a replay (or refusal) audit.
    assert_eq!(decisions, ["allowed", "settled"]);
}

#[tokio::test]
#[ignore = "requires a sibling daemon with test-support and loopback federation listeners"]
async fn reference_app_pairs_calls_watches_and_recovers() {
    let binary = ckdev_binary(std::path::PathBuf::from(std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
        .expect("set CALLOSUM_OPERATOR_TEST_DAEMON to ck-subc-under-test built with --features test-support")));
    let t = DeviceKeypair::generate().unwrap();
    let c = DeviceKeypair::generate().unwrap();
    let d = Arc::new(DeviceKeypair::generate().unwrap());
    let probe = Arc::new(Probe::default());
    let provider = ProviderLink::start(MODULE, Driver::Leaf(Arc::clone(&probe))).await;
    let mutating = modeflip::Registration::prepare(ExecutionMode::Mutating, true, None).await;
    let (target, target_store, address) = start_computer_with_modules(
        &binary,
        &t,
        c.public(),
        "approve\n",
        |settings| {
            settings["remote_pairing"]["profiles"]["app"] = json!("desktop");
            settings["expose_profiles"]["desktop"] = json!({"expose":[
                {"module":MODULE,"operation":"read"},
                {"module":MODULE,"operation":"echo_bytes"},
                {"module":MODULE,"operation":"watch"},
                {"module":"modeflip","tool":"write"}
            ]});
        },
        json!({ (MODULE): provider.module_config(), "modeflip": mutating.module_config() }),
    )
    .await;
    let (confirmer, confirmer_store, _) =
        start_computer(&binary, &c, t.public(), Some(&address), "approve\n", |_| {}).await;
    seed_registry(
        &target_store,
        &[
            (c.public(), "Confirmer", "linux", r#"["fed-serve"]"#),
            (d.public(), "Leaf", "linux", "[]"),
        ],
    );
    seed_registry(&confirmer_store, &[(d.public(), "Leaf", "linux", "[]")]);
    let t_local = SubcConsumer::connect(&target.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    let c_local = SubcConsumer::connect(&confirmer.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    wait_pinned(&target.connection_file, MODULE, None, WAIT).await;
    mutating.wait_ready(&target.connection_file, WAIT).await;
    let store = Arc::new(MemoryStore::new());
    let leaf = Arc::new(Leaf::new(store.clone()));
    let mut config = LeafDialConfig {
        identity: d.clone(),
        device_name: "Reference Leaf".into(),
        app_version: None,
        peer: t.public(),
        direct: vec![address.clone()].into(),
        relay: None,
        max_body_bytes: fed_core::profile::DEFAULT_MAX_BODY_BYTES,
    };
    let target_addr = address.parse().unwrap();
    timeout(
        WAIT,
        pair_app(
            &leaf,
            &store,
            d.clone(),
            &config,
            &t_local,
            &c_local,
            c.public(),
            target_addr,
        ),
    )
    .await
    .expect("app pairing did not finish");
    leaf.shutdown().await;
    drop(leaf);

    let leaf = Arc::new(Leaf::new(store.clone()));
    assert!(store.is_pinned(t.public()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.direct = vec![listener.local_addr().unwrap().to_string()].into();
    let link = leaf.reconnect_leaf(config).unwrap();
    let mut carrier = timeout(WAIT, Carrier::accept(&listener, target_addr))
        .await
        .expect("leaf did not dial using its grant");
    // Only the first socket is forwarded here, so a reconnect could not
    // prove that the peer was ready when it sent the grant.
    let (session, response) = tokio::select! {
        biased;
        () = carrier.closed() => panic!("target closed the first ordinary dial after granting pairing"),
        response = ordinary_call(&leaf, &link) => response,
    };
    assert_response(&response, false, br#"{"daemon":"target"}"#);
    let payload = [0xff, 0x00, 0x80, 0x01];
    let framed = leaf
        .call_framed(
            &session,
            MODULE,
            br#"{"method":"echo_bytes","params":{"kind":"binary"}}"#.to_vec(),
            payload.to_vec(),
            CALL_MS,
        )
        .await
        .unwrap();
    assert_response(&framed, true, &payload);

    let mut watches = drop_watch_holds_slot_until_target_end(&session, &carrier, &probe).await;
    let watch_opens = probe.opened();
    carrier.pass_downstream(false);
    let focal = leaf.call_mutating(&session, "modeflip", mutation(), in_turn(), CALL_MS);
    let drive_loss = async {
        mutating.journal.wait_entered(WAIT).await;
        assert_eq!(mutating.journal.counts(), (1, 0));
        let pending = store.unsettled(&t.public().fingerprint()).unwrap();
        assert_eq!(pending.len(), 1);
        let original = EffectRef {
            incarnation: pending[0].incarnation.clone(),
            seq: pending[0].seq,
        };
        let db = rusqlite::Connection::open_with_flags(
            &target_store,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let leaf_fp = d.public().fingerprint();
        mutating.journal.release();
        wait_until("original terminal committed on T", || {
            was_recorded_at_target(&db, &leaf_fp, &original)
        })
        .await;
        assert_eq!(mutating.journal.counts(), (1, 1));
        assert!(
            matches!(
                store.effect(&original).unwrap().unwrap().state,
                SendLogState::Unsettled
            ),
            "withheld reply must not reach the leaf"
        );
        carrier.disconnect().await;
        for watch in &mut watches {
            assert!(matches!(
                timeout(WAIT, watch.next()).await.unwrap(),
                Some(Err(WatchError::SessionClosed))
            ));
            assert!(timeout(WAIT, watch.next()).await.unwrap().is_none());
        }
        // Queue the next request before the successor can do hello. The
        // original reply died with the first socket; recovery can only get
        // its terminal from a ledger query or a replay. The audit rules out
        // replay, and the next intent must observe recovery already committed.
        let next = async {
            loop {
                let successor = link.session().await.unwrap();
                match leaf
                    .call_mutating(&successor, "modeflip", mutation(), in_turn(), CALL_MS)
                    .await
                {
                    Ok(terminal) => break terminal,
                    Err(OriginCallError::CatalogNotReady) => {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                    Err(error) => panic!("successor mutation: {error:?}"),
                }
            }
        };
        mutating.journal.release();
        let (_successor, next) = timeout(WAIT, async {
            tokio::join!(Carrier::accept(&listener, target_addr), next)
        })
        .await
        .expect("successor mutation did not finish");
        assert_response(&next, false, MUTATION_BODY);
        assert_eq!(store.next_intent_saw_predecessor_settled(), Some(true));
        assert_eq!(
            mutating.journal.counts(),
            (2, 2),
            "both distinct effects dispatched once"
        );
        assert_eq!(
            probe.opened(),
            watch_opens,
            "a closed watch must not resubscribe"
        );
        assert_not_replayed(&target_store, &leaf_fp, &original);
        let row = store.effect(&original).unwrap().unwrap();
        let SendLogState::Recorded { kind, body, binary } = row.state else {
            panic!("original effect was not settled: {row:?}")
        };
        assert_eq!(kind.as_deref(), Some("response"));
        assert_eq!(body.as_deref(), Some(MUTATION_BODY));
        // A status reply does not declare whether the original response was
        // binary. The recovered flag marks the bytes as opaque, not as a
        // wire declaration about the original response.
        assert!(binary);
    };
    let (recovered, ()) = tokio::join!(focal, drive_loss);
    assert_response(&recovered.unwrap(), true, MUTATION_BODY);
    link.shutdown().await;
}
