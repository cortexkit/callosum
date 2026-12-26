//! Capture provider request bodies after both Connected Devices and the local daemon route them.

use super::federated_scopes::{locate_store, observer_at, scope_ref_for, wait_scope};
use crate::common::{
    conformance::serving::{close_session, hello_params, next_snapshot, terminal},
    conformance_peer::ConformancePeer,
    forwarded_provider::{wait_pinned, Driver, ProviderLink, ROUTE_RECORDER},
    serving_peer::{start_rig, RigExtensions, ServingPeerRig},
    TempDir,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::{
    app_attest::session_client_data_hash,
    frame::CallFrameKind,
    identity::{DeviceKeypair, PublicKey},
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fmt::Write as _, path::Path, time::Duration};
use subc_client_rs::{BindDecision, HandlerOutcome, ModuleHandler, RequestCtx, RouteBindRequest};
use subc_protocol::{
    manifest::ModuleManifest,
    scope::{FederatedPeerClass, ScopeKind, ScopeStamp},
    Flags, Frame, FrameType, ModuleHelloAckBody, Priority, RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{connection_file as file, read_frame, write_frame};
use tokio::{net::TcpListener, sync::mpsc, time::timeout};

const WAIT: Duration = Duration::from_secs(30);
const APP_ID: &[u8] = b"5R5846NBPW.io.cortexkit.alfonso";
const UPDATE: &str = "UPDATE_PROVIDER_ROUTE_BIND_VECTORS";

fn seed_phone_key(store: &Path, peer: PublicKey) -> SigningKey {
    let key = SigningKey::from_slice(&[42; 32]).unwrap();
    let conn = rusqlite::Connection::open(store).unwrap();
    assert_eq!(conn.execute(
        "UPDATE roster SET attest_public_key = ?1, attest_counter = 0, build_class = 'production' WHERE peer_pubkey_hex = ?2",
        rusqlite::params![key.verifying_key().to_encoded_point(false).as_bytes(), peer.to_hex()],
    ).unwrap(), 1);
    key
}

async fn prove_release_build(peer: &mut ConformancePeer, key: &SigningKey) {
    let mut auth = Sha256::digest(APP_ID).to_vec();
    auth.push(0);
    auth.extend_from_slice(&1u32.to_be_bytes());
    let nonce = Sha256::new()
        .chain_update(&auth)
        .chain_update(session_client_data_hash(&peer.handshake_hash()))
        .finalize();
    let signature: Signature = key.sign(&nonce);
    let der = signature.to_der();
    // App Attest takes a CBOR map with two byte-string values. The test only
    // needs these definite-length strings, both shorter than 256 bytes.
    let mut assertion = b"\xa2\x69signature\x58".to_vec();
    assertion.push(der.as_bytes().len().try_into().unwrap());
    assertion.extend_from_slice(der.as_bytes());
    assertion.extend_from_slice(b"\x71authenticatorData\x58");
    assertion.push(auth.len().try_into().unwrap());
    assertion.extend(auth);
    let header = json!({"type":"session_assertion", "assertion":URL_SAFE_NO_PAD.encode(assertion)});
    peer.send_frame(&serde_json::to_vec(&header).unwrap(), &[])
        .await;
}

struct Capture {
    binds: Vec<Frame>,
    call: Frame,
}

async fn capture(
    rig: &ServingPeerRig,
    key: &Path,
    proof: Option<&SigningKey>,
    requests: &mut mpsc::UnboundedReceiver<Frame>,
) -> Capture {
    let params = hello_params(&uuid::Uuid::new_v4().to_string(), &[], "route-sample");
    let mut peer =
        ConformancePeer::dial(&rig.listen_addr, key, &rig.serving_public_key, params).await;
    peer.hello().await;
    if let Some(key) = proof {
        prove_release_build(&mut peer, key).await;
    }
    timeout(WAIT, async {
        while !next_snapshot(&mut peer)
            .await
            .1
            .to_string()
            .contains(ROUTE_RECORDER)
        {}
    })
    .await
    .expect("recorder did not appear in the peer's catalog");
    peer.call(
        1,
        ROUTE_RECORDER,
        None,
        None,
        None,
        20_000,
        &json!({"name":"stamp", "arguments":{"example":"route-sample"}}),
    )
    .await;
    let (kind, body) = terminal(&mut peer, 1).await;
    assert_eq!(
        kind,
        CallFrameKind::Response,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(body, b"observed");
    close_session(peer).await;

    // The recorder waits for the journal ACK before answering either request.
    // The call response therefore proves the corresponding records have arrived.
    let mut binds = Vec::new();
    while let Ok(frame) = requests.try_recv() {
        assert_eq!(frame.header.ty, FrameType::Request);
        if frame.header.channel != 0 {
            assert!(
                requests.try_recv().is_err(),
                "requests after the first call"
            );
            assert!(!binds.is_empty(), "the call never opened a route");
            return Capture { binds, call: frame };
        }
        binds.push(frame);
    }
    panic!("the recorder answered without delivering the call bytes");
}

struct Replay(mpsc::UnboundedSender<RouteBindRequest>);

#[async_trait::async_trait]
impl ModuleHandler for Replay {
    async fn on_bind(&self, bind: &RouteBindRequest) -> BindDecision {
        self.0.send(bind.clone()).unwrap();
        BindDecision::accept()
    }

    async fn handle(&self, _: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        HandlerOutcome::Response(body)
    }
}

// Serve the original frames back to the SDK, not a reconstruction from parsed
// JSON. Only the daemon-facing rig above decides what goes in the vector.
async fn replay_in_sdk(capture: &Capture) -> Vec<RouteBindRequest> {
    let root = TempDir::new("route-sample-sdk");
    let connection = root.join("connection.json");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let key = [7; file::MIN_KEY_LEN];
    let daemon_id = [0; file::DAEMON_ID_LEN];
    file::write_atomic(
        &connection,
        &file::ConnectionInfo {
            schema: file::SCHEMA_VERSION,
            wire_version: Some(PROTOCOL_VERSION),
            endpoints: vec![file::Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: key.to_vec(),
            daemon_id,
            pid: std::process::id(),
            daemon_ver: "0.39.0".into(),
        },
    )
    .unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let sdk = async {
        let manifest = ModuleManifest::builder(ROUTE_RECORDER, "1.0.0").build();
        let (_handle, serve) = subc_client_rs::serve_with_handle(&connection, manifest, Replay(tx))
            .await
            .unwrap();
        serve.await.unwrap();
    };
    let script = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        subc_transport::authenticate_server(&mut stream, &key, &daemon_id, "test", WAIT)
            .await
            .unwrap();
        let hello = read_frame(&mut stream).await.unwrap().unwrap();
        assert_eq!(hello.header.ty, FrameType::Hello);
        let ack = ModuleHelloAckBody {
            negotiated_ver: capture.call.header.ver,
            subc_ops: vec![],
            subc_capabilities: vec![],
            storage: None,
            machine_id: None,
            resume_token: None,
        };
        let flags = Flags::new(false, Priority::Interactive, false);
        let ack = Frame::build(
            FrameType::HelloAck,
            flags,
            0,
            0,
            hello.header.corr,
            serde_json::to_vec(&ack).unwrap(),
        )
        .unwrap();
        write_frame(&mut stream, &ack).await.unwrap();
        for request in capture.binds.iter().chain(std::iter::once(&capture.call)) {
            write_frame(&mut stream, request).await.unwrap();
            let reply = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(
                reply.header.ty,
                FrameType::Response,
                "SDK refused recorded request: {reply:?}"
            );
            assert_eq!(
                (reply.header.channel, reply.header.epoch, reply.header.corr),
                (
                    request.header.channel,
                    request.header.epoch,
                    request.header.corr
                )
            );
            if request.header.channel != 0 {
                assert_eq!(reply.body, request.body);
            }
        }
        let goodbye = Frame::build(FrameType::Goodbye, flags, 0, 0, 0, vec![]).unwrap();
        write_frame(&mut stream, &goodbye).await.unwrap();
    };
    timeout(WAIT, async { tokio::join!(sdk, script) })
        .await
        .expect("SDK replay did not finish");
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

fn validate_capture(
    capture: &Capture,
    decoded: &[RouteBindRequest],
    scope: &ScopeStamp,
    production: bool,
) {
    assert_eq!(decoded.len(), capture.binds.len());
    let expected = scope.attributes.federated.as_ref().unwrap();
    let class = match expected.peer_class {
        FederatedPeerClass::Phone => "phone",
        FederatedPeerClass::Computer => "computer",
        FederatedPeerClass::App => "app",
        ref other => panic!("unexpected fixture class: {other:?}"),
    };
    for (frame, bind) in capture.binds.iter().zip(decoded) {
        let raw: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(raw["op"], "route.bind");
        assert_eq!(raw["scope"]["attributes"]["federated"]["peer_class"], class);
        assert!(raw["identity"].get("build_class").is_none());
        if production {
            assert_eq!(raw["peer_build"], "production");
        } else {
            assert!(raw.get("peer_build").is_none());
        }
        assert_eq!(bind.peer_build(), production.then_some("production"));
        assert_eq!(
            bind.identity.harness,
            format!("fed-{class}:{}", expected.peer_fingerprint)
        );
        assert_eq!(bind.principal.as_ref(), Some(&scope.owner));
        assert_eq!(
            bind.target,
            RouteTarget::ToolProvider {
                module_id: ROUTE_RECORDER.into()
            }
        );
        let bound_scope = bind
            .scope
            .as_ref()
            .expect("provider did not receive a scope");
        assert_eq!(bound_scope.kind, ScopeKind::Federated);
        assert_eq!(bound_scope.scope_ref, scope.scope_ref);
        assert_eq!(bound_scope.scope_epoch, scope.scope_epoch);
        assert!(!bound_scope.owner_authorized);
        let facts = bound_scope.attributes.federated.as_ref().unwrap();
        assert_eq!(facts.peer_class, expected.peer_class);
        assert_eq!(facts.peer_fingerprint, expected.peer_fingerprint);
        assert_eq!(facts.pairing_id, expected.pairing_id);
        assert_eq!(facts.peer_name, expected.peer_name);
    }
    assert!(
        decoded.iter().any(|bind| {
            bind.handle.channel == capture.call.header.channel
                && bind.handle.epoch == capture.call.header.epoch
        }),
        "the call did not use any of the recorded routes"
    );
}

fn replace_member(body: &mut String, field: &str, expected: Value, replacement: Value) {
    let name = serde_json::to_string(field).unwrap();
    let mut values = body.match_indices(&name).filter_map(|(offset, _)| {
        let colon = body[offset + name.len()..].trim_start().strip_prefix(':')?;
        Some(colon.trim_start())
    });
    let value = values
        .next()
        .unwrap_or_else(|| panic!("missing {field} in {body}"));
    assert!(values.next().is_none(), "ambiguous {field} in {body}");
    let mut parser = serde_json::Deserializer::from_str(value).into_iter::<Value>();
    assert_eq!(parser.next().unwrap().unwrap(), expected, "wrong {field}");
    let start = body.len() - value.len();
    body.replace_range(
        start..start + parser.byte_offset(),
        &replacement.to_string(),
    );
}

fn normalize_bind(frame: &Frame, bind: &RouteBindRequest, number: usize) -> String {
    let mut body = String::from_utf8(frame.body.clone()).unwrap();
    let scope = bind.scope.as_ref().unwrap();
    let facts = scope.attributes.federated.as_ref().unwrap();
    let (class, _) = bind.identity.harness.split_once(':').unwrap();
    let synthetic_key = match facts.peer_class {
        FederatedPeerClass::Phone => 11,
        FederatedPeerClass::Computer => 22,
        FederatedPeerClass::App => 33,
        ref other => panic!("unexpected fixture class: {other:?}"),
    };
    let mut secret = [synthetic_key; 65];
    secret[0] = 1; // Version byte of the fixture's vault key format.
    let fingerprint = DeviceKeypair::from_secret_bytes(&secret)
        .unwrap()
        .public()
        .fingerprint();
    let (_, ceremony_counter) = facts.pairing_id.split_once(':').unwrap();
    let pairing = format!("00000000-0000-4000-8000-000000000001:{ceremony_counter}");
    // Replace only these value spans, never reserialize the daemon's object.
    for (field, original, replacement) in [
        ("route_channel", json!(bind.handle.channel), json!(number)),
        ("epoch", json!(bind.handle.epoch), json!(number)),
        (
            "harness",
            json!(bind.identity.harness),
            json!(format!("{class}:{fingerprint}")),
        ),
        (
            "peer_fingerprint",
            json!(facts.peer_fingerprint),
            json!(fingerprint),
        ),
        ("pairing_id", json!(facts.pairing_id), json!(pairing)),
        (
            "ref",
            json!(scope.scope_ref),
            json!(format!("fed-base:{fingerprint}:{pairing}")),
        ),
        // It follows the clock. The published samples have this value.
        ("scope_epoch", json!(scope.scope_epoch), json!(2)),
    ] {
        replace_member(&mut body, field, original, replacement);
    }
    body
}

#[test]
fn normalization_keeps_every_byte_outside_the_selected_value() {
    let mut body = r#"{ "epoch" : 47, "scope_epoch":47, "text":"\u0041:47" }"#.to_owned();
    replace_member(&mut body, "epoch", json!(47), json!(1));
    assert_eq!(
        body,
        r#"{ "epoch" : 1, "scope_epoch":47, "text":"\u0041:47" }"#
    );
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn provider_route_bind_vectors() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let provider = ProviderLink::start(ROUTE_RECORDER, Driver::RouteRecorder(tx)).await;
    let (rig, peers) = start_rig(
        vec![json!({"module":ROUTE_RECORDER,"tool":"stamp"})],
        json!({}),
        json!({}),
        &["sample-computer", "sample-app"],
        RigExtensions {
            modules: json!({(ROUTE_RECORDER):provider.module_config()}),
            ..Default::default()
        },
        WAIT,
        WAIT,
    )
    .await;
    let daemon = rig.daemon.as_ref().unwrap();
    wait_pinned(&daemon.connection_file, ROUTE_RECORDER, None, WAIT).await;
    let store = locate_store(&daemon.rig.join("data")).expect("rig roster store");
    let phone = DeviceKeypair::load(&rig.peer_key).unwrap().public();
    let [computer, app] = peers.as_slice() else {
        panic!("expected a computer and an app peer");
    };
    let computer_public = DeviceKeypair::load(&computer.key).unwrap().public();
    let app_public = DeviceKeypair::load(&app.key).unwrap().public();
    let (scope_observer, observer) = observer_at(&daemon.connection_file).await;
    let phone_ref = scope_ref_for(phone, &store);
    let computer_ref = scope_ref_for(computer_public, &store);
    let app_ref = scope_ref_for(app_public, &store);
    // Wait for the baseline scopes before editing the roster, so that each class
    // comes with a scope epoch of its own on every run.
    wait_scope(&scope_observer, &phone_ref, |_| true).await;
    wait_scope(&scope_observer, &computer_ref, |_| true).await;
    wait_scope(&scope_observer, &app_ref, |_| true).await;
    crate::common::seed_roster_class(&store, phone, Some("phone"), None);
    let signing_key = seed_phone_key(&store, phone);
    crate::common::seed_roster_class(
        &store,
        computer_public,
        Some("computer"),
        Some("0123456789abcdef0123456789abcdef"),
    );
    crate::common::seed_roster_class(&store, app_public, Some("app"), None);
    let class_is = |class| {
        move |scope: &ScopeStamp| {
            scope
                .attributes
                .federated
                .as_ref()
                .is_some_and(|facts| facts.peer_class == class)
        }
    };
    let phone_scope = wait_scope(
        &scope_observer,
        &phone_ref,
        class_is(FederatedPeerClass::Phone),
    )
    .await;
    let computer_scope = wait_scope(
        &scope_observer,
        &computer_ref,
        class_is(FederatedPeerClass::Computer),
    )
    .await;
    let app_scope = wait_scope(&scope_observer, &app_ref, class_is(FederatedPeerClass::App)).await;
    observer.abort();

    let mut cases = String::from("{\"cases\":[");
    for (index, (name, key_path, scope, proof)) in [
        (
            "phone_production",
            &rig.peer_key,
            &phone_scope,
            Some(&signing_key),
        ),
        ("phone_no_proof", &rig.peer_key, &phone_scope, None),
        ("computer", &computer.key, &computer_scope, None),
        ("app", &app.key, &app_scope, None),
    ]
    .into_iter()
    .enumerate()
    {
        let capture = capture(&rig, key_path, proof, &mut rx).await;
        let decoded = replay_in_sdk(&capture).await;
        validate_capture(&capture, &decoded, scope, proof.is_some());
        if index != 0 {
            cases.push(',');
        }
        write!(&mut cases, "\n  {{\"case\":{name:?},\"binds\":[").unwrap();
        for (index, (frame, bind)) in capture.binds.iter().zip(&decoded).enumerate() {
            if index != 0 {
                cases.push(',');
            }
            cases.push_str(&normalize_bind(frame, bind, index + 1));
        }
        let call: Value = serde_json::from_slice(&capture.call.body).unwrap();
        assert_eq!(call["name"], "stamp");
        write!(
            &mut cases,
            "],\"call\":{}}}",
            std::str::from_utf8(&capture.call.body).unwrap()
        )
        .unwrap();
    }
    cases.push_str("\n]}\n");

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/provider-route-binds-v1/cases.json");
    if let Some(target) = std::env::var_os(UPDATE) {
        // `1` rewrites the committed file. Any other value names the file to
        // write instead, for a build server whose checkout is read-only.
        let target = if target == "1" {
            path
        } else {
            std::path::PathBuf::from(target)
        };
        std::fs::write(&target, cases).unwrap();
    } else {
        assert_eq!(cases, std::fs::read_to_string(path).unwrap());
    }
}
