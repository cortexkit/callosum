mod device_notices {
    include!("../rdv_control_device_notices_tests.rs");
}
mod devices_read_lan_order {
    include!("../rdv_control_devices_read_tests.rs");
}

mod account_online {
    include!("../rdv_control_account_online_tests.rs");
}

mod dialer_wake {
    include!("../rdv_control_dialer_wake_tests.rs");
}

mod computer_wake {
    include!("../rdv_control_wake_tests.rs");
}

mod snapshot_retention {
    include!("../rdv_snapshot_retention_tests.rs");
}
// Candidate availability has a separate suite because its health is distinct
// from both rendezvous control and interface-enumeration failures.
mod candidate_health {
    include!("../rdv_control_candidate_health_tests.rs");
}
// The service, not the device clock, decides credential expiry; failures
// that retrying cannot fix reach health. Kept in its own file.
mod credential_clock {
    include!("../rdv_control_credential_tests.rs");
}
// Where repeated control work runs and what the first candidate
// advertisement waits for. Kept in its own file.
mod startup_cost {
    include!("../rdv_control_startup_cost_tests.rs");
}
// When this computer starts and stops listening, announcing itself and
// mapping a router port. Kept in its own file.
mod local_network {
    include!("../rdv_control_local_network_tests.rs");
}
// Session sequencing, signaling correlation and refusal handling on the
// control socket. Kept in its own file.
mod session_protocol {
    include!("../rdv_control_session_protocol_tests.rs");
}

async fn run_control_session(
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    config: &fed_core::profile::RendezvousConfig,
    relay_requests: &mut RelayControlReceiver,
    candidate_updates: &mut watch::Receiver<CandidateSet>,
) -> Result<(), ControlError> {
    run_control_session_with_health(
        shared,
        runtime,
        config,
        relay_requests,
        candidate_updates,
        &mut None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn test_authenticated_control_session<W, E>(
    ws: &mut W,
    shared: &Arc<Shared>,
    runtime: &Arc<RendezvousRuntime>,
    config: &fed_core::profile::RendezvousConfig,
    credential: &RendezvousCredential,
    claims: &DeviceTokenClaims,
    challenge: ChallengeBody,
    reconnect_generation: u64,
    relay_requests: &mut RelayControlReceiver,
    candidate_updates: &mut watch::Receiver<CandidateSet>,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Stream<Item = Result<Message, E>> + Unpin,
    W::Error: fmt::Display,
    E: fmt::Display,
{
    run_authenticated_control_session(
        ws,
        shared,
        runtime,
        config,
        credential,
        claims,
        challenge,
        reconnect_generation,
        relay_requests,
        candidate_updates,
        &mut None,
    )
    .await
}

fn parse_strict_signed_payload(value: Value) -> Result<ParsedSignedPayload, MessageError> {
    fed_core::rdv::message::parse_signed_payload_value(value).map(|payload| ParsedSignedPayload {
        payload,
        dropped_registry_rows: Vec::new(),
    })
}

trait PendingGrantTestExt {
    fn grant<F: FnOnce(&mut RelayGrantTicket)>(
        &mut self,
        ticket: RelayGrantTicket,
        of_seq: Option<&str>,
        capture_receipt: F,
    ) -> Option<RelayGrantTicket>;
}

impl PendingGrantTestExt for PendingRelayGrants {
    /// Routes a grant and delivers it to its waiter in one synchronous
    /// step, running `capture_receipt` inline.
    fn grant<F>(
        &mut self,
        ticket: RelayGrantTicket,
        of_seq: Option<&str>,
        capture_receipt: F,
    ) -> Option<RelayGrantTicket>
    where
        F: FnOnce(&mut RelayGrantTicket),
    {
        match self.route(ticket, of_seq) {
            GrantRoute::Waiter(mut waiter) => {
                capture_receipt(&mut waiter.ticket);
                waiter.deliver();
                None
            }
            GrantRoute::Unsolicited(ticket) => Some(ticket),
            GrantRoute::Discarded => None,
        }
    }
}

async fn assert_blocking_unit_keeps_heartbeat_running<F, Fut>(run: F)
where
    F: FnOnce(Box<dyn FnOnce() + Send>) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let async_thread = std::thread::current().id();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let task = tokio::spawn(run(Box::new(move || {
        assert_ne!(
            std::thread::current().id(),
            async_thread,
            "blocking control work must not occupy the async heartbeat thread"
        );
        entered.send(()).unwrap();
        gate.recv().unwrap();
    })));
    let progress = tokio::time::timeout(Duration::from_secs(30), async {
        waiting.await.unwrap();
        tokio::spawn(async { 1 }).await.unwrap()
    })
    .await;
    // Release even after a failed heartbeat so a failed test cannot strand a worker.
    let _ = release.send(());
    assert_eq!(progress.unwrap(), 1);
    task.await.unwrap();
}

#[tokio::test]
async fn candidate_enumeration_wait_does_not_block_control_heartbeat() {
    assert_blocking_unit_keeps_heartbeat_running(|gate| async move {
        enumerate_local_candidates_with(move || {
            gate();
            Ok(CandidateSet::empty())
        })
        .await
        .unwrap();
    })
    .await;
}

#[tokio::test]
async fn receipt_store_wait_does_not_block_control_heartbeat() {
    let (root, shared, runtime) = test_runtime("receipt-heartbeat");
    let receipt_shared = Arc::clone(&shared);
    assert_blocking_unit_keeps_heartbeat_running(move |gate| async move {
        handle_join_receipt_with(
            &receipt_shared,
            &DeviceJoinedReceipt {
                server_seq: DecimalString::from(1),
                join_event_id: "receipt-heartbeat".into(),
            },
            gate,
        )
        .await
        .unwrap();
    })
    .await;
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn relay_grant_of_seq_is_extracted_by_single_decode() {
    let wire = serde_json::json!({
        "type": "relay_grant", "server_seq": "8", "of_seq": "7",
        "pipe_id": "pipe", "relay_url": "wss://relay.example/v1/pipe/pipe",
        "pipe_token": "dummy-token", "side": "a", "peer": "00".repeat(32),
        "issued_at_ms": "1000", "expires_at_ms": "61000"
    });
    let ServerMessage::RelayGrant(grant) =
        parse_server_message(&serde_json::to_vec(&wire).unwrap()).unwrap()
    else {
        panic!("expected typed grant");
    };
    assert_eq!(
        serde_json::to_value(&grant).unwrap().get("of_seq"),
        Some(&Value::String("7".into())),
        "typed grant must retain of_seq from the message decode"
    );
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime("typed-grant-sequence");
    let account_key = AccountSigningKeyPair::from_seed("key", [1; 32]);
    let credential = seed_control_test_credential(&root, &shared, &account_key, "account");
    let claims =
        cortexkit_fed_client::renewal::decode_token_claims(&credential.device_token).unwrap();
    let config = fed_core::profile::RendezvousConfig {
        control_url: "wss://control.example/v1/ws".into(),
        relay_base_url: "wss://relay.example".into(),
        allow_insecure_relay: false,
        allow_insecure_enrollment: false,
    };
    let (response, mut receive) = tokio::sync::oneshot::channel();
    let mut pending = PendingRelayGrants::new();
    assert!(pending
        .insert(DecimalString::from(7), RelayOpenRequest { peer, response })
        .is_ok());
    let mut state = SessionState::new();
    assert_eq!(
        state.observe_server_frame(Some(1), true, b"snapshot"),
        CursorAction::Process
    );
    let mut sink = RecordingSink::default();
    for (server_seq, typed_seq, raw_seq) in [(2, "6", "7"), (3, "7", "6")] {
        let mut grant = grant.clone();
        grant.server_seq = DecimalString::from(server_seq as u64);
        grant.peer = peer.to_hex();
        grant.of_seq = Some(typed_seq.into());
        // Raw bytes remain available for replay detection, not another grant decode.
        let raw = serde_json::to_vec(&serde_json::json!({"of_seq": raw_seq})).unwrap();
        handle_server_message(
            &mut sink,
            ControlSessionContext {
                shared: &shared,
                runtime: &runtime,
                config: &config,
                credential: &credential,
                claims: &claims,
            },
            &mut state,
            &mut pending,
            ServerMessage::RelayGrant(grant),
            &raw,
        )
        .await
        .unwrap();
        if typed_seq == "6" {
            assert!(
                pending.by_seq.contains_key("7"),
                "stale typed of_seq must not complete a different waiter"
            );
            assert!(matches!(
                receive.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ));
        }
    }
    let ticket = receive.await.unwrap().unwrap();
    assert_eq!(ticket.grant().of_seq.as_deref(), Some("7"));
    assert!(ticket.receipt().relay_attempt_row_id().is_some());
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
use super::*;

#[tokio::test]
async fn advertiser_refresh_cancellation_interrupts_mute_soap_request() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/control", listener.local_addr().unwrap());
    let shutdown = CancellationToken::new();
    let (seen, received) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        use tokio::io::AsyncReadExt;
        let mut bytes = [0; 1024];
        assert!(socket.read(&mut bytes).await.unwrap() > 0);
        let _ = seen.send(());
        std::future::pending::<()>().await;
    });
    let cancellation = shutdown.clone();
    let task = tokio::spawn(async move {
        advertiser_refresh(&cancellation, async {
            let _ = cortexkit_fed_client::internet::http_client_builder()
                .build()
                .unwrap()
                .post(url)
                .body("<SOAP request />")
                .send()
                .await;
        })
        .await
    });
    received.await.unwrap();
    shutdown.cancel();
    let result = tokio::time::timeout(Duration::from_secs(30), task).await;
    server.abort();
    let _ = server.await;
    assert!(
        result.is_ok(),
        "advertiser cancellation must interrupt an in-progress SOAP refresh"
    );
    assert!(!result.unwrap().unwrap());
}
use std::{
    cell::Cell,
    convert::Infallible,
    fs,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{
    identity::DeviceKeypair,
    profile::Profile,
    rdv::{
        parse_client_message, AccountSigningKeyPair, CandidateKind, CandidateProvenance,
        ConnectAccepted, ConnectOffer, DeviceJoined, EpochPush, EpochPushClaims, EpochPushReason,
        HelloChallenge, LocalTombstoneRecord, RawSignedEnvelope, Refusal, RegistryChange,
        RegistryDelta, RegistryRow, RegistrySnapshot, RelayGrant, SignedEnvelope, Tombstone,
    },
};
use futures_util::{Sink, SinkExt};
use subc_protocol::Principal;
use tokio::{net::TcpListener, time::timeout};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::handshake::server::{ErrorResponse, Request, Response},
};
use tokio_util::sync::CancellationToken;

use crate::{
    roster::{OrgMembership, Provenance, RosterEntry},
    runtime::{build_runtimes_with_control, EpochPushDisposition, HealthState},
    store::{
        rdv_cli_begin_pairing_ceremony, rdv_cli_confirm_pairing_ceremony,
        rdv_cli_upsert_pairing_window, FaultPoint, FedStore, RdvPairingConfirmationOutcome,
    },
    subc::{CatalogClient, ConsumerDispatchShared},
};

pub(crate) mod tombstone_ack {
    include!("../rdv_control_tombstone_tests.rs");
}

async fn mock_capabilities_server(
    status: u16,
) -> (String, tokio::task::JoinHandle<(String, serde_json::Value)>) {
    let response_body = if status == 404 { "" } else { r#"{"ok":true}"# };
    mock_device_update_server(status, response_body).await
}

async fn mock_device_update_server(
    status: u16,
    response_body: &str,
) -> (String, tokio::task::JoinHandle<(String, serde_json::Value)>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let response_body = response_body.to_owned();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let header_end = loop {
            let mut chunk = [0; 2048];
            let count = socket.read(&mut chunk).await.unwrap();
            assert_ne!(count, 0, "client closed before sending the request");
            bytes.extend_from_slice(&chunk[..count]);
            let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
                continue;
            };
            let headers = String::from_utf8_lossy(&bytes[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= header_end + 4 + content_length {
                break header_end;
            }
        };
        let headers = String::from_utf8_lossy(&bytes[..header_end]).into_owned();
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let body_start = header_end + 4;
        let body = serde_json::from_slice(&bytes[body_start..body_start + content_length])
            .expect("device update request must contain JSON");
        let reason = reqwest::StatusCode::from_u16(status)
            .unwrap()
            .canonical_reason()
            .unwrap();
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        (headers, body)
    });
    (address, task)
}

fn rename_context(
    fixture: &crate::runtime::qr_pairing_tests::Fixture,
    secrets: Arc<crate::secret_source::SecretSource>,
    url: &str,
) -> Arc<crate::secret_ops::Context> {
    let renewal = Arc::new(crate::rdv_renew::production(Arc::clone(&secrets), url));
    Arc::new(
        crate::secret_ops::Context::new(
            secrets,
            fixture.dir.join("key.json"),
            url,
            true,
            fixture.path.clone(),
            renewal,
        )
        .unwrap(),
    )
}

async fn call_rename(
    context: Arc<crate::secret_ops::Context>,
    caller: Option<&Principal>,
    name: &str,
) -> subc_client_rs::HandlerOutcome {
    crate::secret_ops::handle(
        Some(context),
        crate::RENAME_OPERATION,
        caller,
        serde_json::json!({"params":{"name":name}}),
    )
    .await
}

async fn rename_ops_sample(
    id: &str,
    name: &str,
    context: Arc<crate::secret_ops::Context>,
    caller: &Principal,
) -> Value {
    use serde_json::json;
    use subc_client_rs::HandlerOutcome;

    let request = json!({"method": crate::RENAME_OPERATION, "params": {"name": name}});
    let result = crate::secret_ops::handle(
        Some(context),
        request["method"].as_str().unwrap(),
        Some(caller),
        request.clone(),
    )
    .await;
    let outcome = match result {
        HandlerOutcome::Response(body) => {
            json!({"reply": serde_json::from_slice::<Value>(&body).unwrap()})
        }
        HandlerOutcome::Error { code, message } => {
            json!({"error": {"code": code, "message": message}})
        }
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => {
            json!({"error": {"code": code, "message": message, "detail": detail}})
        }
        other => panic!("{id}: unexpected rename outcome: {other:?}"),
    };
    let caller = if matches!(caller, Principal::Direct) {
        "direct"
    } else {
        "reserved"
    };
    json!({"id": id, "caller": caller, "request": request, "outcome": outcome})
}

async fn rename_ops_vector_bytes() -> String {
    let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
    let cloud: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/device-name-put-v1/name-put-replies.json"
    ))
    .unwrap();
    let recorded_reply = |case: &str| {
        cloud
            .as_array()
            .unwrap()
            .iter()
            .find(|exchange| exchange["name"] == case)
            .unwrap()["response"]["body"]
            .as_str()
            .unwrap()
    };
    let mut cases = Vec::new();
    for (id, name, status, reply) in [
        (
            "success-plain",
            " Studio desk ",
            200,
            recorded_reply("success"),
        ),
        (
            "success-non-ascii",
            "Renamed 🌿 computer",
            200,
            recorded_reply("success"),
        ),
        (
            "cloud-bad-request",
            "Studio desk",
            400,
            recorded_reply("target_device_member"),
        ),
        (
            "cloud-sign-in-refused",
            "Studio desk",
            401,
            recorded_reply("removed_device"),
        ),
        ("cloud-route-not-found", "Studio desk", 404, ""),
        ("cloud-rate-limited", "Studio desk", 429, ""),
        ("cloud-unavailable", "Studio desk", 503, ""),
    ] {
        let (url, request) = mock_device_update_server(status, reply).await;
        let context = rename_context(&fixture, fixture.secrets.clone(), &url);
        cases.push(rename_ops_sample(id, name, context, &Principal::Direct).await);
        timeout(Duration::from_secs(30), request)
            .await
            .unwrap()
            .unwrap();
    }

    // No listener is assigned TCP port 0. The connection failure keeps the
    // URL in the production diagnostic constant across runs.
    let url = "http://127.0.0.1:0";
    let context = rename_context(&fixture, fixture.secrets.clone(), url);
    let too_long = format!("{}a", "é".repeat(32));
    for (id, name) in [
        ("name-empty", ""),
        ("name-too-long", too_long.as_str()),
        ("name-control", "Studio\u{0085}desk"),
        ("name-pipe", "Studio|desk"),
        ("transport-unavailable", "Studio desk"),
    ] {
        cases.push(rename_ops_sample(id, name, context.clone(), &Principal::Direct).await);
    }
    let unsigned = crate::secret_source::SecretSource::for_test(
        &fixture.dir.join("unsigned-vector.json"),
        fixture.local.clone(),
    )
    .unwrap();
    cases.push(
        rename_ops_sample(
            "no-account-sign-in",
            "Studio desk",
            rename_context(&fixture, unsigned, url),
            &Principal::Direct,
        )
        .await,
    );
    let reserved = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    cases.push(rename_ops_sample("caller-not-direct", "Studio desk", context, &reserved).await);

    serde_json::to_string_pretty(&serde_json::json!({"cases": cases})).unwrap() + "\n"
}

#[tokio::test]
#[ignore = "writes a new vector file at RENAME_OP_VECTOR_OUTPUT"]
async fn generate_rename_ops_vectors() {
    use std::io::Write;

    let output = PathBuf::from(
        std::env::var_os("RENAME_OP_VECTOR_OUTPUT").expect("set RENAME_OP_VECTOR_OUTPUT"),
    );
    let bytes = rename_ops_vector_bytes().await;
    fs::create_dir_all(output.parent().unwrap()).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap()
        .write_all(bytes.as_bytes())
        .unwrap();
}

#[tokio::test]
async fn rename_ops_vectors_match_production() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/rename-ops-v1/ops.json");
    let published = fs::read_to_string(path).unwrap();
    assert_eq!(rename_ops_vector_bytes().await, published);
}

#[tokio::test]
async fn rename_sends_only_the_name_with_the_device_token_and_accepts_repeats() {
    let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
    let token = fixture.secrets.token().unwrap();
    for (status, response) in [(200, "not even JSON"), (204, "")] {
        let (url, request) = mock_device_update_server(status, response).await;
        let context = rename_context(
            &fixture,
            fixture.secrets.clone(),
            &url.replace("http://", "ws://"),
        );
        let reply = call_rename(context, Some(&Principal::Direct), "Studio A").await;
        let subc_client_rs::HandlerOutcome::Response(body) = reply else {
            panic!("a cloud 2xx must succeed: {reply:?}");
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            serde_json::json!({"name":"Studio A"})
        );
        let (headers, body) = tokio::time::timeout(Duration::from_secs(30), request)
            .await
            .unwrap()
            .unwrap();
        assert!(headers.starts_with("PUT /v1/device/name HTTP/1.1\r\n"));
        assert!(headers
            .lines()
            .any(|line| line.split_once(':').is_some_and(|(key, value)| {
                key.eq_ignore_ascii_case("authorization")
                    && value.trim() == format!("Bearer {token}")
            })));
        assert_eq!(body, serde_json::json!({"name":"Studio A"}));
    }
    assert_eq!(
        fixture
            .store
            .rdv_own_registry_name(fixture.local.public())
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn rename_refuses_an_unsigned_in_computer_and_non_direct_callers_without_network() {
    use subc_client_rs::HandlerOutcome;
    const CALLER_REFUSAL: &str = "renaming this computer requires a direct caller";
    let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
    let unsigned = crate::secret_source::SecretSource::for_test(
        &fixture.dir.join("unsigned.json"),
        fixture.local.clone(),
    )
    .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let signed = || rename_context(&fixture, fixture.secrets.clone(), &url);
    let reserved = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    for (context, caller, name, expected) in [
        (
            rename_context(&fixture, unsigned, &url),
            Some(&Principal::Direct),
            "Studio",
            "fed_rename_not_signed_in",
        ),
        (
            signed(),
            Some(&Principal::Direct),
            "bad|name",
            "fed_rename_refused",
        ),
        (signed(), Some(&reserved), "Studio", "fed_not_authorized"),
        (signed(), None, "Studio", "fed_not_authorized"),
    ] {
        let reply = tokio::select! {
            biased;
            _ = listener.accept() => panic!("refused rename went to the network"),
            reply = call_rename(context, caller, name) => reply,
        };
        match reply {
            HandlerOutcome::ErrorWithDetail { code, detail, .. }
                if expected == "fed_rename_refused" =>
            {
                assert_eq!(code, expected);
                assert_eq!(detail, serde_json::json!({"reason":"invalid_name"}));
            }
            HandlerOutcome::Error { code, message } if expected != "fed_rename_refused" => {
                assert_eq!(code, expected);
                if code == "fed_not_authorized" {
                    assert_eq!(message, CALLER_REFUSAL);
                }
            }
            other => panic!("expected {expected}: {other:?}"),
        }
    }

    let reply = signed()
        .handle(
            crate::RENAME_OPERATION,
            Some(&reserved),
            serde_json::json!({"name":"Studio"}),
        )
        .await;
    assert!(
        matches!(reply, HandlerOutcome::Error {ref code, ref message} if code == "fed_not_authorized" && message == CALLER_REFUSAL),
        "{reply:?}"
    );
    let reply = crate::secret_ops::handle(
        None,
        crate::secret_ops::LOGIN,
        Some(&reserved),
        serde_json::json!({}),
    )
    .await;
    assert!(
        matches!(reply, HandlerOutcome::Error {ref code, ref message} if code == "fed_not_authorized" && message == "device approvals require a direct caller"),
        "{reply:?}"
    );
}

#[tokio::test]
async fn rename_classifies_cloud_status_and_preserves_a_well_formed_refusal() {
    use subc_client_rs::HandlerOutcome;
    let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
    for (status, expected, message) in [
        (400, "fed_rename_refused", "name refused"),
        (401, "fed_rename_not_signed_in", "name refused"),
        (403, "fed_rename_not_signed_in", "name refused"),
        (
            404,
            "fed_rename_refused",
            "the cloud doesn't support renaming yet",
        ),
        (
            409,
            "fed_rename_refused",
            "the cloud refused the device name (HTTP 409 Conflict)",
        ),
        (422, "fed_rename_refused", "name refused"),
        (429, "fed_target_unavailable", "name refused"),
        (503, "fed_target_unavailable", "name refused"),
        (405, "fed_rename_failed", "name refused"),
    ] {
        let valid = status != 404 && status != 409;
        let response = if valid {
            r#"{"error":"cloud_refusal","message":"name refused"}"#
        } else {
            "not JSON"
        };
        let (url, request) = mock_device_update_server(status, response).await;
        let context = rename_context(&fixture, fixture.secrets.clone(), &url);
        let reply = call_rename(context, Some(&Principal::Direct), "Studio").await;
        let (code, actual, detail) = match reply {
            HandlerOutcome::ErrorWithDetail {
                code,
                message: actual,
                detail,
            } => (code, actual, Some(detail)),
            HandlerOutcome::Error {
                code,
                message: actual,
            } => (code, actual, None),
            other => panic!("HTTP {status}: {other:?}"),
        };
        assert_eq!((code.as_str(), actual.as_str()), (expected, message));
        let expected_detail = match status {
            400 | 422 => {
                serde_json::json!({"reason":"cloud_refused", "cloud_error":"cloud_refusal"})
            }
            404 => serde_json::json!({"reason":"cloud_unsupported"}),
            409 => serde_json::json!({"reason":"cloud_refused"}),
            _ => serde_json::json!({"cloud_error":"cloud_refusal"}),
        };
        assert_eq!(detail, Some(expected_detail), "HTTP {status}");
        timeout(Duration::from_secs(30), request)
            .await
            .unwrap()
            .unwrap();
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let disconnect = async {
        drop(listener.accept().await.unwrap());
    };
    let (reply, ()) = tokio::join!(
        call_rename(
            rename_context(&fixture, fixture.secrets.clone(), &url),
            Some(&Principal::Direct),
            "Studio"
        ),
        async { timeout(Duration::from_secs(30), disconnect).await.unwrap() },
    );
    assert!(matches!(reply, HandlerOutcome::Error {code, ..} if code == "fed_target_unavailable"));
}

#[tokio::test]
async fn capabilities_request_prefers_hybrid_tls_with_x25519_fallback() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let control_url = format!("wss://{}/v1/ws", listener.local_addr().unwrap());
    let request = announce_capabilities(
        &[],
        &control_url,
        "device-token-test",
        &CancellationToken::new(),
    )
    .expect("missing fed-serve must schedule a PUT");

    crate::hybrid_tls::assert_loopback_client_hello(listener).await;
    request.await.unwrap();
}

#[tokio::test]
async fn missing_fed_serve_capability_is_announced_with_sorted_union() {
    let (base, server) = mock_capabilities_server(200).await;
    let mut state = SessionState::new();
    let local_pubkey = DeviceKeypair::generate().unwrap().public();
    let mut peer_row = registry_row(DeviceKeypair::generate().unwrap().public(), Vec::new());
    peer_row.capabilities = vec![FED_SERVE_CAPABILITY.to_string()];
    let mut self_row = registry_row(local_pubkey, Vec::new());
    self_row.capabilities = vec!["alpha".to_string(), "z-other".to_string()];
    let rows = [peer_row, self_row];
    let current = registry_self_row_capabilities(&rows, local_pubkey)
        .expect("snapshot must locate this device's row");
    let request = maybe_announce_capabilities(
        &mut state,
        &current,
        &format!("ws://{}/v1/ws", base.trim_start_matches("http://")),
        "device-token-test",
        &CancellationToken::new(),
    )
    .expect("missing fed-serve must schedule a PUT");
    assert!(
        maybe_announce_capabilities(
            &mut state,
            &current,
            &format!("ws://{}/v1/ws", base.trim_start_matches("http://")),
            "device-token-test",
            &CancellationToken::new(),
        )
        .is_none(),
        "a session must schedule at most one PUT"
    );

    let (headers, body) = server.await.unwrap();
    request.await.unwrap();
    let lower_headers = headers.to_ascii_lowercase();
    assert!(lower_headers.starts_with("put /v1/device/capabilities http/1.1"));
    assert!(lower_headers.contains("authorization: bearer device-token-test"));
    assert_eq!(
        body["capabilities"],
        serde_json::json!([
            "added-vouch-v1",
            "alpha",
            "approval-rows-v1",
            "computer-added-v1",
            "device-approval-v1",
            "fed-serve",
            "z-other"
        ])
    );
}

#[test]
fn existing_reader_and_fed_serve_capabilities_need_no_announcement() {
    let mut state = SessionState::new();
    let local_pubkey = DeviceKeypair::generate().unwrap().public();
    let mut peer_row = registry_row(DeviceKeypair::generate().unwrap().public(), Vec::new());
    peer_row.capabilities = vec!["alpha".to_string()];
    let mut self_row = registry_row(local_pubkey, Vec::new());
    self_row.capabilities = COMPUTER_CAPABILITIES.map(str::to_owned).to_vec();
    let rows = [peer_row, self_row];
    let current = registry_self_row_capabilities(&rows, local_pubkey)
        .expect("snapshot must locate this device's row");
    assert!(maybe_announce_capabilities(
        &mut state,
        &current,
        "https://control.example/v1/ws",
        "device-token-test",
        &CancellationToken::new(),
    )
    .is_none());
    assert!(state.capability_update_checked);
}

#[tokio::test]
async fn capabilities_404_is_harmless_to_the_control_session() {
    let (base, server) = mock_capabilities_server(404).await;
    let mut state = SessionState::new();
    let request = maybe_announce_capabilities(
        &mut state,
        &[],
        &format!("ws://{}/v1/ws", base.trim_start_matches("http://")),
        "device-token-test",
        &CancellationToken::new(),
    )
    .expect("missing fed-serve must schedule a PUT");
    server.await.unwrap();
    request.await.unwrap();
    assert_eq!(state.next_seq().unwrap().as_str(), "1");
}

/// Replays the reconnect loop's backoff arithmetic (minus jitter) over a
/// series of session lengths, returning the base wait before each redial.
fn backoff_waits(sessions: &[(bool, Duration)]) -> Vec<Duration> {
    let mut backoff = CONTROL_BACKOFF_INITIAL;
    let mut waits = Vec::new();
    for &(ended_ok, lasted) in sessions {
        backoff = backoff_after_session(backoff, ended_ok, lasted);
        waits.push(backoff);
        backoff = (backoff * 2).min(CONTROL_BACKOFF_CAP);
    }
    waits
}

#[test]
fn a_reset_after_a_long_healthy_session_redials_quickly() {
    // A failure streak first, ratcheting the backoff up to the cap.
    let mut sessions = vec![(false, Duration::from_secs(2)); 8];
    // Then hours of healthy service that end in a network reset.
    sessions.push((false, Duration::from_secs(3 * 3600)));
    let waits = backoff_waits(&sessions);
    assert_eq!(waits[7], CONTROL_BACKOFF_CAP, "the streak reaches the cap");
    assert_eq!(
        waits[8], CONTROL_BACKOFF_INITIAL,
        "a reset after a long healthy session must not wait out the old streak"
    );
    // A fast clean EOF is a failure loop too, not proof of health.
    assert_eq!(
        backoff_after_session(CONTROL_BACKOFF_CAP, true, Duration::ZERO),
        CONTROL_BACKOFF_CAP
    );
    assert_eq!(
        backoff_after_session(CONTROL_BACKOFF_CAP, true, CONTROL_HEALTHY_SESSION),
        CONTROL_BACKOFF_INITIAL
    );
}

#[test]
fn sessions_evicted_by_a_twin_daemon_still_back_off_to_the_cap() {
    // Two daemons sharing a device key evict each other within the
    // jittered cap, so each session is short and the backoff must keep
    // climbing rather than reset into a hot loop.
    let evicted = (false, CONTROL_BACKOFF_CAP.mul_f64(1.2));
    let waits = backoff_waits(&[evicted; 10]);
    assert_eq!(waits[0], CONTROL_BACKOFF_INITIAL);
    assert!(
        waits.windows(2).all(|w| w[1] >= w[0]),
        "never resets: {waits:?}"
    );
    assert_eq!(*waits.last().unwrap(), CONTROL_BACKOFF_CAP);
    // At the threshold itself the session counts as healthy.
    assert_eq!(
        backoff_after_session(CONTROL_BACKOFF_CAP, false, CONTROL_HEALTHY_SESSION),
        CONTROL_BACKOFF_INITIAL
    );
    assert_eq!(
        backoff_after_session(
            CONTROL_BACKOFF_CAP,
            false,
            CONTROL_HEALTHY_SESSION - Duration::from_millis(1)
        ),
        CONTROL_BACKOFF_CAP
    );
}

/// The account service replaces the older of two connections with one key. When
/// that happens twice, another computer has this computer's identity.
#[tokio::test]
async fn control_connections_replaced_by_the_same_key_reach_health() {
    for (code, in_use_elsewhere) in [(4008, false), (4002, true)] {
        let (root, shared, runtime) = test_runtime("control-superseded");
        let account_key = AccountSigningKeyPair::from_seed("account-test", [7; 32]);
        for _ in 0..2 {
            let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
            let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
            let (credential, claims, config, challenge) =
                authenticated_session_inputs(&shared, &account_key);
            let mut socket = ScriptedControlSocket::replay(vec![Message::Close(Some(
                tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: CloseCode::from(code),
                    reason: "".into(),
                },
            ))]);
            test_authenticated_control_session(
                &mut socket,
                &shared,
                &runtime,
                &config,
                &credential,
                &claims,
                challenge,
                runtime.begin_control_reconnect(),
                &mut relay_requests,
                &mut candidate_updates,
            )
            .await
            .unwrap_err();
        }
        shared.health.set_rendezvous(RendezvousHealth::Connected);
        let summary = shared.health.report_async().await.1.unwrap_or_default();
        assert_eq!(
            summary.contains("Another computer uses this computer's CortexKit identity"),
            in_use_elsewhere,
            "close {code}: {summary}"
        );
        shared.shutdown.cancel();
        drop((runtime, shared));
        std::fs::remove_dir_all(root).ok();
    }
}

#[tokio::test]
async fn control_4008_and_closed_inputs_preserve_failure_backoff() {
    let (root, shared, runtime) = test_runtime("control-failure-backoff");
    let account_key = AccountSigningKeyPair::from_seed("account-test", [7; 32]);
    // A closed candidate producer no longer ends the session; see
    // `session_protocol::closed_candidate_producer_keeps_the_session_and_reports_health`.
    for case in ["4008", "relay", "eof"] {
        let (relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
        let (credential, claims, config, challenge) =
            authenticated_session_inputs(&shared, &account_key);
        let mut socket = if case == "4008" {
            ScriptedControlSocket::replay(vec![Message::Close(Some(
                tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: CloseCode::from(4008),
                    reason: "internal failure".into(),
                },
            ))])
        } else if case == "eof" {
            ScriptedControlSocket::replay(vec![])
        } else {
            ScriptedControlSocket::silent()
        };
        if case == "relay" {
            drop(relay_handle);
        }
        let outcome = test_authenticated_control_session(
            &mut socket,
            &shared,
            &runtime,
            &config,
            &credential,
            &claims,
            challenge,
            runtime.begin_control_reconnect(),
            &mut relay_requests,
            &mut candidate_updates,
        )
        .await;
        let waits = backoff_waits(&[(outcome.is_ok(), Duration::ZERO); 8]);
        if case != "eof" {
            assert!(
                outcome.is_err(),
                "{case}: an unexpected control close is a failure"
            );
        }
        assert_eq!(
            *waits.last().unwrap(),
            CONTROL_BACKOFF_CAP,
            "{case}: fast failures must escalate to the cap"
        );
        assert_eq!(
            backoff_after_session(
                CONTROL_BACKOFF_CAP,
                outcome.is_ok(),
                CONTROL_HEALTHY_SESSION
            ),
            CONTROL_BACKOFF_INITIAL
        );
    }
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn pending_relay_ttl_reports_timeout_while_control_remains_connected() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (response, receive) = tokio::sync::oneshot::channel();
    let mut pending = PendingRelayGrants::new();
    assert!(pending
        .insert(
            DecimalString::new("1").unwrap(),
            RelayOpenRequest { peer, response }
        )
        .is_ok());
    pending.by_seq.get_mut("1").unwrap().2 = Instant::now();
    pending.prune_expired();
    let error = receive.await.unwrap().unwrap_err();
    assert_eq!(
        error.to_string(),
        "rendezvous relay grant wait expired",
        "healthy control TTL is a timeout, not disconnection"
    );
    assert!(matches!(error, RelayControlError::GrantWaitExpired));
    assert!(pending.by_seq.is_empty());
    assert!(pending.by_peer.is_empty());
}

#[tokio::test(start_paused = true)]
async fn long_connected_clean_eof_resets_backoff_after_authentication() {
    let (root, shared, runtime) = test_runtime("healthy-clean-eof");
    let key = AccountSigningKeyPair::from_seed("account-test", [11; 32]);
    let (credential, claims, config, challenge) = authenticated_session_inputs(&shared, &key);
    let (_relay, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, mut updates) = watch::channel(CandidateSet::empty());
    let mut socket = ScriptedControlSocket::ponging(Duration::ZERO, 10);
    socket.incoming.push_back(barrier_snapshot_frame(&key));
    let mut healthy_since = None;
    run_authenticated_control_session(
        &mut socket,
        &shared,
        &runtime,
        &config,
        &credential,
        &claims,
        challenge,
        runtime.begin_control_reconnect(),
        &mut relay_requests,
        &mut updates,
        &mut healthy_since,
    )
    .await
    .unwrap();
    let connected_for = healthy_since.unwrap().elapsed();
    assert!(connected_for >= CONTROL_HEALTHY_SESSION);
    assert_eq!(
        backoff_after_session(CONTROL_BACKOFF_CAP, true, connected_for),
        CONTROL_BACKOFF_INITIAL
    );
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

// When the service reports the credential expired and renewal is refused
// for good, recovery waits for an operator to replace the credential and
// resumes as soon as one appears. The service's 401 or 4003 starts this
// wait; a token's expiry in the local past no longer does (it dials, see
// `credential_clock::locally_expired_credential_still_dials`), so the wait
// is driven directly here.
#[tokio::test(start_paused = true)]
async fn expired_credential_wait_resumes_on_replacement_and_observes_shutdown() {
    use crate::rdv_renew::tests::{reply, token, Harness};
    for replace in [true, false] {
        let harness = Harness::new(-1);
        harness.http.push(Ok(reply(
            401,
            serde_json::json!({"error":"device_removed"}),
        )));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let renewal = Arc::clone(&harness.renewal);
        let secrets = harness.secrets.clone();
        let cancel = shutdown.clone();
        let task = tokio::spawn(async move {
            resume_after_credential_expired(&renewal, &secrets, &cancel).await
        });
        // Tokio time is paused, so wait in wall-clock time for the
        // refused renewal while its blocking credential read runs.
        let http = Arc::clone(&harness.http);
        tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while http.count() != 1 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        })
        .await
        .unwrap();
        tokio::time::advance(CONTROL_BACKOFF_CAP * 3).await;
        assert!(!task.is_finished(), "terminal refusal must wait");
        assert_eq!(harness.http.count(), 1, "terminal refusal must not retry");
        if replace {
            let mut replacement = harness.original.clone();
            replacement.device_token = token(&harness.keypair, 1_800_000_000_000 + 90 * 86_400_000);
            harness.secrets.replace_for_test(replacement).unwrap();
            tokio::time::advance(ACK_OUTBOX_POLL_INTERVAL).await;
            assert!(
                timeout(Duration::from_secs(10), task)
                    .await
                    .expect("replacement must resume dialing")
                    .unwrap(),
                "a replaced credential resumes dialing"
            );
        } else {
            shutdown.cancel();
            assert!(
                !timeout(Duration::from_secs(10), task)
                    .await
                    .expect("credential wait must observe shutdown")
                    .unwrap(),
                "shutdown ends the wait without resuming"
            );
        }
    }
}

#[tokio::test]
async fn cloud_vendored_renewal_websocket_vector() {
    use crate::rdv_renew::tests::{cloud_vectors, vector_harness, vector_reply};
    let fixture = cloud_vectors();
    let close = &fixture["websocket"];
    let message = Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
        code: CloseCode::from(u16::try_from(close["code"].as_u64().unwrap()).unwrap()),
        reason: close["reason"].as_str().unwrap().into(),
    }));
    assert!(
        matches!(message_bytes(message), Err(ControlError::CredentialExpired)),
        "CLOUD WebSocket expiry must enter renewal, not plain auth failure"
    );
    let h = vector_harness(&fixture);
    for step in ["challenge", "renew"] {
        let vector = fixture["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["step"] == step && v["name"] == "accepted")
            .unwrap();
        h.http.push(Ok(vector_reply(vector)));
    }
    let shutdown = tokio_util::sync::CancellationToken::new();
    assert!(timeout(
        Duration::from_secs(10),
        resume_after_credential_expired(&h.renewal, &h.secrets, &shutdown)
    )
    .await
    .expect("CLOUD expiry recovery must not wait for manual replacement"));
    assert_eq!(
        h.http.count(),
        2,
        "CLOUD close must drive a real renewal exchange"
    );
    assert_ne!(
        h.secrets.credential().unwrap().device_token,
        h.original.device_token
    );
    println!("CLOUD renewal-vectors-v1: WebSocket 4003 device_token_expired recovery passed");
}

#[tokio::test(start_paused = true)]
async fn expired_renewal_resumes_dialing_and_terminal_refusal_waits() {
    use crate::rdv_renew::tests::{reply, Harness};
    let harness = Harness::new(-1);
    let replacement = harness.success();
    let shutdown = tokio_util::sync::CancellationToken::new();
    assert!(timeout(
        Duration::from_secs(10),
        resume_after_credential_expired(&harness.renewal, &harness.secrets, &shutdown,)
    )
    .await
    .expect("expired-state renewal must resume dialing"));
    assert_eq!(
        harness.http.count(),
        2,
        "expired state must attempt renewal before waiting"
    );
    assert_eq!(
        harness.secrets.credential().unwrap().device_token,
        replacement
    );

    let harness = Harness::new(-1);
    harness.http.push(Ok(reply(
        401,
        serde_json::json!({"error":"device_removed"}),
    )));
    let renewal = Arc::clone(&harness.renewal);
    let secrets = harness.secrets.clone();
    let cancel = shutdown.clone();
    let task =
        tokio::spawn(
            async move { resume_after_credential_expired(&renewal, &secrets, &cancel).await },
        );
    // Tokio time is paused here, so use a wall-clock bound while the blocking credential load runs.
    let http = Arc::clone(&harness.http);
    tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while http.count() != 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
    })
    .await
    .expect("HTTP request wait task must complete");
    assert_eq!(harness.http.count(), 1);
    tokio::time::advance(ACK_OUTBOX_POLL_INTERVAL * 3).await;
    assert!(
        !task.is_finished(),
        "terminal refusal must retain the replacement wait"
    );
    assert_eq!(
        harness.http.count(),
        1,
        "terminal refusal must not renew again"
    );
    shutdown.cancel();
    assert!(
        !task.await.unwrap(),
        "credential wait must observe shutdown"
    );
}

#[test]
fn expired_control_close_and_http_401_are_classified_precisely() {
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    for (code, reason, expired) in [
        (4003, "device_token_expired", true),
        (4003, "auth_failed", false),
        (4001, "revoked", false),
        (4001, "device_token_expired", false),
    ] {
        let error = message_bytes(Message::Close(Some(CloseFrame {
            code: CloseCode::from(code),
            reason: reason.into(),
        })))
        .unwrap_err();
        assert_eq!(
            matches!(error, ControlError::CredentialExpired),
            expired,
            "{code} {reason}"
        );
    }
    for (status, code, expired) in [
        (401, "device_token_expired", true),
        (401, "revoked", false),
        (403, "device_token_expired", false),
    ] {
        let response = tokio_tungstenite::tungstenite::http::Response::builder()
            .status(status)
            .body(Some(
                serde_json::to_vec(&serde_json::json!({"error":code})).unwrap(),
            ))
            .unwrap();
        assert_eq!(
            matches!(
                control_connect_error(tokio_tungstenite::tungstenite::Error::Http(response)),
                ControlError::CredentialExpired
            ),
            expired
        );
    }
}

/// Every production function in `source` that calls `ws.send(` directly,
/// sorted. Everything from the last test module on is skipped, and so is a
/// helper gated by its own `#[cfg(test)]`.
fn raw_control_write_sites(source: &str) -> Vec<String> {
    let boundary = source
        .rfind("\n#[cfg(test)]\nmod tests {")
        .unwrap_or(source.len());
    let production = &source[..boundary];

    let raw_write = "ws.send(";
    let mut sites: Vec<String> = Vec::new();
    for (offset, _) in production.match_indices(raw_write) {
        let fn_offset = production[..offset]
            .rfind("fn ")
            .expect("every raw control write sits inside a named function");
        let name: String = production[fn_offset + 3..]
            .chars()
            .take_while(|character| character.is_alphanumeric() || *character == '_')
            .collect();
        assert!(
            !name.is_empty(),
            "could not name the function containing a raw control write"
        );

        // A test-gated helper can precede the test module. Its raw write
        // cannot execute in a production build, so omit it from this set.
        let fn_line_start = production[..fn_offset]
            .rfind('\n')
            .map_or(0, |line| line + 1);
        let test_gated = production[..fn_line_start]
            .lines()
            .rev()
            .take_while(|line| {
                let line = line.trim();
                line.starts_with('#') || line.starts_with("///") || line.starts_with("//")
            })
            .any(|line| line.trim() == "#[cfg(test)]");
        if !test_gated {
            sites.push(name);
        }
    }
    sites.sort();
    sites
}

/// Keep every raw control-WebSocket write inside the one helper that bounds
/// it with the write timeout (the allowed sites this test lists).
/// An unbounded `.await` in a `select!` arm's body suspends that select and
/// disables its other arms, including its deadlines.
#[test]
fn every_raw_control_websocket_write_is_bounded() {
    // Planted control, checked before the real file: the scanner must find
    // a raw write planted in a production function, and skip the same write
    // in a test-only helper and in the test module.
    let planted = "fn planted_unbounded_write(ws: &mut W) {\n    ws.send(message);\n}\n\
                   #[cfg(test)]\nfn planted_test_helper(ws: &mut W) {\n    ws.send(message);\n}\n\
                   \n#[cfg(test)]\nmod tests {\n    fn planted_test(ws: &mut W) {\n        ws.send(message);\n    }\n}\n";
    assert_eq!(
        raw_control_write_sites(planted),
        vec!["planted_unbounded_write".to_string()],
        "the raw-write scanner must find a planted production write and skip test-only code"
    );

    let mut sites = [
        include_str!("../rdv_control.rs"),
        include_str!("candidates.rs"),
        include_str!("device_notices.rs"),
        include_str!("../../../fed-client/src/control/mod.rs"),
        include_str!("../../../fed-client/src/control/engine.rs"),
        include_str!("../../../fed-client/src/control/error.rs"),
        include_str!("../../../fed-client/src/control/registry.rs"),
        include_str!("../../../fed-client/src/control/relay.rs"),
        include_str!("../../../fed-client/src/control/signaling.rs"),
        include_str!("../../../fed-client/src/control/state.rs"),
        include_str!("../../../fed-client/src/control/wire.rs"),
    ]
    .into_iter()
    .flat_map(raw_control_write_sites)
    .collect::<Vec<_>>();
    sites.sort();
    let expected = vec!["write_control_message".to_string()];
    assert_eq!(
        sites, expected,
        "the raw control WebSocket write set changed: found {sites:?}. Route each new \
         `ws.send(..)` through `write_control_message` so `CONTROL_WRITE_TIMEOUT` bounds it. \
         Extending this list only to make this test pass is the WRONG response by default. If \
         a write genuinely cannot be bounded, explain why at its call site and deliberately \
         extend this list."
    );
}

#[derive(Default)]
struct RecordingSink {
    sent: Vec<Message>,
}

impl Sink<Message> for RecordingSink {
    type Error = Infallible;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        self.sent.push(item);
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LivenessEvent {
    Ready,
    Ping,
    Pong,
}

struct ScriptedControlSocket {
    liveness_events: Option<tokio::sync::mpsc::UnboundedSender<LivenessEvent>>,
    liveness_started: bool,
    sent: Vec<Message>,
    incoming: VecDeque<Message>,
    reads_released: bool,
    close_when_drained: bool,
    block_after_sends: Option<usize>,
    write_blocked: Option<tokio::sync::oneshot::Sender<()>>,
    pong_delay: Option<Duration>,
    pending_pong: Option<Pin<Box<tokio::time::Sleep>>>,
    close_after_pongs: Option<usize>,
    ping_flush_delay: Option<Duration>,
    pending_flush: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl ScriptedControlSocket {
    fn observe_liveness(
        mut self,
        sender: tokio::sync::mpsc::UnboundedSender<LivenessEvent>,
    ) -> Self {
        self.liveness_events = Some(sender);
        self
    }

    fn blocked_after(
        completed_sends: usize,
        incoming: Vec<Message>,
    ) -> (Self, tokio::sync::oneshot::Receiver<()>) {
        let (write_blocked, receive_blocked) = tokio::sync::oneshot::channel();
        (
            Self {
                sent: Vec::new(),
                incoming: incoming.into(),
                reads_released: false,
                close_when_drained: false,
                block_after_sends: Some(completed_sends),
                write_blocked: Some(write_blocked),
                pong_delay: None,
                pending_pong: None,
                close_after_pongs: None,
                ping_flush_delay: None,
                pending_flush: None,
                liveness_events: None,
                liveness_started: false,
            },
            receive_blocked,
        )
    }

    fn replay(incoming: Vec<Message>) -> Self {
        Self {
            sent: Vec::new(),
            incoming: incoming.into(),
            reads_released: true,
            close_when_drained: true,
            block_after_sends: None,
            write_blocked: None,
            pong_delay: None,
            pending_pong: None,
            close_after_pongs: None,
            ping_flush_delay: None,
            pending_flush: None,
            liveness_events: None,
            liveness_started: false,
        }
    }

    fn pending_writer() -> Self {
        Self {
            sent: Vec::new(),
            incoming: VecDeque::new(),
            reads_released: false,
            close_when_drained: false,
            block_after_sends: Some(0),
            write_blocked: None,
            pong_delay: None,
            pending_pong: None,
            close_after_pongs: None,
            ping_flush_delay: None,
            pending_flush: None,
            liveness_events: None,
            liveness_started: false,
        }
    }

    fn silent() -> Self {
        Self {
            sent: Vec::new(),
            incoming: VecDeque::new(),
            reads_released: false,
            close_when_drained: false,
            block_after_sends: None,
            write_blocked: None,
            pong_delay: None,
            pending_pong: None,
            close_after_pongs: None,
            ping_flush_delay: None,
            pending_flush: None,
            liveness_events: None,
            liveness_started: false,
        }
    }

    fn ponging(pong_delay: Duration, close_after_pongs: usize) -> Self {
        Self {
            sent: Vec::new(),
            incoming: VecDeque::new(),
            reads_released: true,
            close_when_drained: false,
            block_after_sends: None,
            write_blocked: None,
            pong_delay: Some(pong_delay),
            pending_pong: None,
            close_after_pongs: Some(close_after_pongs),
            ping_flush_delay: None,
            pending_flush: None,
            liveness_events: None,
            liveness_started: false,
        }
    }
}

impl Sink<Message> for ScriptedControlSocket {
    type Error = Infallible;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self
            .block_after_sends
            .is_some_and(|completed| self.sent.len() >= completed)
        {
            self.reads_released = true;
            if let Some(write_blocked) = self.write_blocked.take() {
                let _ = write_blocked.send(());
            }
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        if matches!(&item, Message::Ping(_)) {
            if let Some(events) = &self.liveness_events {
                let _ = events.send(LivenessEvent::Ping);
            }
            if let Some(delay) = self.ping_flush_delay {
                self.pending_flush = Some(Box::pin(sleep(delay)));
            }
            if let Some(delay) = self.pong_delay {
                self.pending_pong = Some(Box::pin(sleep(delay)));
            }
        }
        self.sent.push(item);
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if let Some(flush) = self.pending_flush.as_mut() {
            if flush.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.pending_flush = None;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

impl Stream for ScriptedControlSocket {
    type Item = Result<Message, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if !self.liveness_started {
            self.liveness_started = true;
            // The session finishes its reconnect roster update and starts
            // the heartbeat timer before polling for socket input.
            if let Some(events) = &self.liveness_events {
                let _ = events.send(LivenessEvent::Ready);
            }
        }
        if let Some(pending_pong) = self.pending_pong.as_mut() {
            if pending_pong.as_mut().poll(cx).is_ready() {
                self.pending_pong = None;
                if let Some(remaining) = self.close_after_pongs.as_mut() {
                    *remaining -= 1;
                    if *remaining == 0 {
                        self.close_when_drained = true;
                    }
                }
                if let Some(events) = &self.liveness_events {
                    let _ = events.send(LivenessEvent::Pong);
                }
                return Poll::Ready(Some(Ok(Message::Pong(Vec::new().into()))));
            }
        }
        if !self.reads_released {
            return Poll::Pending;
        }
        match self.incoming.pop_front() {
            Some(message) => Poll::Ready(Some(Ok(message))),
            None if self.close_when_drained => Poll::Ready(None),
            None => Poll::Pending,
        }
    }
}

struct SlowProgressSink {
    ready: Pin<Box<tokio::time::Sleep>>,
    flush: Pin<Box<tokio::time::Sleep>>,
    accepted: bool,
}

impl SlowProgressSink {
    fn new() -> Self {
        Self {
            ready: Box::pin(sleep(Duration::from_secs(10))),
            flush: Box::pin(sleep(Duration::from_secs(20))),
            accepted: false,
        }
    }
}

impl Sink<Message> for SlowProgressSink {
    type Error = Infallible;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.ready.as_mut().poll(cx).map(|()| Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
        self.accepted = true;
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        assert!(self.accepted, "flush must follow an accepted control frame");
        self.flush.as_mut().poll(cx).map(|()| Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

fn test_runtime(tag: &str) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
    test_runtime_with_peer_and_control(tag, None, None)
}

#[test]
fn write_credential_writes_expected_content() {
    let temp_dir = std::env::temp_dir().join(format!(
        "fed-rdv-credential-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir_all(&temp_dir).unwrap();
    let path = temp_dir.join("rendezvous.json");
    let credential = RendezvousCredential {
        device_token: "device-token".to_string(),
        account_signing_key: AccountSigningKeyPin {
            key_id: "account-key".to_string(),
            ed25519_pubkey_hex: "ab".repeat(32),
        },
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    let expected = serde_json::to_vec_pretty(&credential).unwrap();

    write_credential(&path, &credential).expect("credential replacement");

    assert_eq!(fs::read(&path).unwrap(), expected);
    fs::remove_dir_all(temp_dir).ok();
}

/// Concurrent writers must each publish a whole credential, or fail.
///
/// A shared temp path breaks this two ways, and the test covers both
/// because it requires EVERY write to succeed AND the published bytes to
/// equal one writer's whole rendering:
///
/// 1. LOST TEMP — writer A renames the shared temp onto the target, then
///    writer B renames the same path and finds nothing there. B's write
///    fails after reporting its earlier steps fine. This is the arm that
///    fires here, deterministically, since the rename window is wide.
/// 2. BLEND — both truncate and interleave before either renames, so what
///    is published atomically is a complete-looking document assembled
///    from two, which no writer ever held.
///
/// The published-bytes assertion is EQUALITY WITH ONE WHOLE RENDERING
/// rather than "parses": two credentials share a structure, so a blend can
/// still be valid JSON and a parse check would pass over the corruption at
/// issue. Distinct token lengths keep a blend from coincidentally matching.
#[test]
fn concurrent_credential_writes_never_publish_a_blend() {
    let temp_dir = std::env::temp_dir().join(format!(
        "fed-rdv-credential-race-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir_all(&temp_dir).unwrap();
    let path = temp_dir.join("rendezvous.json");

    // Distinct lengths, so a blend cannot coincidentally equal either one.
    let credentials: Vec<RendezvousCredential> = (0..4)
        .map(|index| RendezvousCredential {
            device_token: "t".repeat(64 * (index + 1)),
            account_signing_key: AccountSigningKeyPin {
                key_id: format!("account-key-{index}"),
                ed25519_pubkey_hex: "ab".repeat(32),
            },
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
            tombstones: Vec::new(),
        })
        .collect();
    let renderings: Vec<Vec<u8>> = credentials
        .iter()
        .map(|credential| serde_json::to_vec_pretty(credential).unwrap())
        .collect();

    for _ in 0..40 {
        std::thread::scope(|scope| {
            for credential in &credentials {
                let path = path.clone();
                scope.spawn(move || {
                    write_credential(&path, credential).expect("credential replacement");
                });
            }
        });

        let published = fs::read(&path).unwrap();
        assert!(
            renderings.iter().any(|rendering| rendering == &published),
            "published credential is not byte-identical to any single writer's \
             rendering, so concurrent writers blended into one file"
        );
    }

    // Only the credential and stable writer lock survive. The lock must
    // keep its inode across renames; it is not a leftover temporary file.
    let leftovers: Vec<_> = fs::read_dir(&temp_dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name != "rendezvous.json" && name != "rendezvous.json.lock")
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp files left behind: {leftovers:?}"
    );

    fs::remove_dir_all(temp_dir).ok();
}

fn org_member(epoch: u64, resync_required: bool) -> RosterEntry {
    RosterEntry {
        provenance: Provenance::OrgGrant(OrgMembership::Member),
        roster_version: 0,
        device_epoch: 1,
        org: Some("org".into()),
        account: Some("account".into()),
        membership_epoch: Some(epoch),
        grant_ref: Some(format!("grant-{epoch}")),
        session_assertion_anchor_ms: Some(unix_now_ms()),
        reenrollment_enrollment_id: None,
        resync_required,
        device_class: None,
        gone_from_account: false,
    }
}

fn test_runtime_with_peer(
    tag: &str,
    peer: Option<(PublicKey, bool)>,
) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
    test_runtime_with_peer_and_control(tag, peer, None)
}

fn test_runtime_with_control(
    tag: &str,
    control_address: std::net::SocketAddr,
) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
    test_runtime_with_peer_and_control(tag, None, Some(control_address))
}

fn test_runtime_with_peer_and_control(
    tag: &str,
    peer: Option<(PublicKey, bool)>,
    control_address: Option<std::net::SocketAddr>,
) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
    test_runtime_with_identity(
        tag,
        peer,
        control_address,
        Arc::new(DeviceKeypair::generate().unwrap()),
    )
}

fn test_runtime_with_identity(
    tag: &str,
    peer: Option<(PublicKey, bool)>,
    control_address: Option<std::net::SocketAddr>,
    keypair: Arc<DeviceKeypair>,
) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
    test_runtime_with_profile(tag, peer, control_address, keypair, &[])
}

/// `network` turns members of the profile, such as `mdns_advertise`, on or off.
fn test_runtime_with_profile(
    tag: &str,
    peer: Option<(PublicKey, bool)>,
    control_address: Option<std::net::SocketAddr>,
    keypair: Arc<DeviceKeypair>,
    network: &[(&str, bool)],
) -> (PathBuf, Arc<Shared>, Arc<RendezvousRuntime>) {
    let root = std::env::temp_dir().join(format!(
        "fed-rdv-control-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let peers = peer
        .as_ref()
        .map(|(public_key, _verified)| {
            vec![serde_json::json!({
                "name": "peer",
                "public_key_hex": public_key.to_hex(),
                "bind_identity": {
                    "project_root": "/tmp",
                    "session": "rdv-control-test"
                }
            })]
        })
        .unwrap_or_default();
    let mut profile_raw = serde_json::json!({
        "device_key_path": "/tmp/fed-rdv-control.key",
        "peers": peers
    });
    if let Some(control_address) = control_address {
        profile_raw["rendezvous"] = serde_json::json!({
            "account": true,
            "control_url": format!("ws://{control_address}/v1/ws"),
            "relay_base_url": "ws://relay.example",
            "allow_insecure_relay": true,
            "device_token_path": root.join("device-token.json"),
        });
    }
    for (member, on) in network {
        profile_raw[*member] = serde_json::json!(on);
    }
    let profile_raw = profile_raw.to_string();
    let profile = Profile::parse(&profile_raw, keypair.public()).unwrap();
    let store = Arc::new(
        FedStore::open(&StorageDescriptor {
            module_id: "fed-rdv-control-test".to_string(),
            storage_namespace: tag.to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
    let authority_domains = crate::runtime::AuthorityDomains::reconstruct(&store);
    let secrets = Arc::new(crate::secret_source::SecretSource::from_keypair(
        keypair.clone(),
        store.clone(),
    ));
    if profile.rendezvous.is_some() {
        secrets
            .initialize_credential(&root.join("device-token.json"))
            .unwrap();
    }
    let shared = Arc::new(Shared {
        settings: None,
        remote_pairing: Default::default(),
        secrets: std::sync::OnceLock::from(secrets),
        local_pairing: Default::default(),
        keypair,
        profile,
        store,
        roster: crate::roster::RosterAuthority::new(),
        transient_tombstones: Arc::default(),
        local_membership: crate::roster::LocalMembershipAuthority::new(),
        authority_domains,
        catalog: CatalogClient::new(&root.join("missing-connection.json")),
        catalog_tx: crate::runtime::new_catalog_watch(),
        active_peers: Default::default(),
        sharing: Default::default(),
        catalog_hub_wake: Default::default(),
        dispatch: ConsumerDispatchShared::disconnected(),
        relay_control: None,
        connection_file: root.join("missing-connection.json"),
        own_module_id: "fed-rdv-control-test".to_string(),
        health: Arc::new(HealthState::default()),
        probe_watch: crate::reachability::ProbeWatch::default(),
        shutdown: CancellationToken::new(),
        catalog_credit_pool: crate::runtime::new_catalog_credit_pool(),
        catalog_parse_permits: crate::runtime::new_catalog_parse_permits(),
        startup_buffer_budget: crate::runtime::new_startup_buffer_budget(),
        effect_rollback: Default::default(),
        leaf_bridges: Default::default(),
    });
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    if let Some((public_key, verified)) = peer {
        let entry = crate::roster::RosterEntry::local(
            if verified {
                crate::roster::LocalTrust::Verified
            } else {
                crate::roster::LocalTrust::Pending
            },
            1,
        );
        let entry = if verified {
            shared.store.roster_commit(public_key, entry).unwrap()
        } else {
            entry
        };
        runtime.publish_roster_entry_startup(public_key, entry);
    }
    (root, shared, runtime)
}

fn signed_tombstone(account_key: &AccountSigningKeyPair, peer: PublicKey) -> ServerMessage {
    signed_tombstone_at_seq(account_key, peer, 7)
}

fn signed_tombstone_at_seq(
    account_key: &AccountSigningKeyPair,
    peer: PublicKey,
    server_seq: u64,
) -> ServerMessage {
    let payload = SignedPayload::Tombstone(Tombstone {
        server_seq: DecimalString::from(server_seq),
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: "enrollment-test".to_string(),
        generation: DecimalString::new("3").unwrap(),
        supersession_generation: Some(DecimalString::new("3").unwrap()),
        issued_at_ms: DecimalString::new("1700000000000").unwrap(),
    });
    ServerMessage::Signed(
        SignedEnvelope::sign(payload, account_key)
            .unwrap()
            .to_raw()
            .unwrap(),
    )
}

fn server_message_frame(message: &ServerMessage) -> Message {
    Message::Text(canonical_json(message).unwrap().into())
}

fn authenticated_session_inputs(
    shared: &Shared,
    account_key: &AccountSigningKeyPair,
) -> (
    RendezvousCredential,
    DeviceTokenClaims,
    fed_core::profile::RendezvousConfig,
    ChallengeBody,
) {
    (
        RendezvousCredential {
            device_token: "unused-test-token".to_string(),
            account_signing_key: account_key.pin(),
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
            tombstones: Vec::new(),
        },
        DeviceTokenClaims {
            account_id: "account-test".to_string(),
            x25519_pubkey_hex: shared.keypair.public().to_hex(),
            token_id: "token-test".to_string(),
            token_version: "1".to_string(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        },
        fed_core::profile::RendezvousConfig {
            control_url: "wss://control.example/v1/ws".to_string(),
            relay_base_url: "wss://relay.example".to_string(),
            allow_insecure_relay: false,
            allow_insecure_enrollment: false,
        },
        ChallengeBody {
            challenge_id: "01J4K9M3T2D0RZ1P1A9P7D6V5Q".to_string(),
            nonce: "55".repeat(32),
            server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
            expires_at_ms: DecimalString::new("4102444800000").unwrap(),
        },
    )
}

async fn run_liveness_session(
    socket: &mut ScriptedControlSocket,
    shared: &Arc<Shared>,
    runtime: &Arc<RendezvousRuntime>,
    account_key: &AccountSigningKeyPair,
) -> Result<(), ControlError> {
    // Heartbeat tests exercise a ready control session, unless the script
    // already supplies its own snapshot and control traffic.
    if socket.incoming.is_empty() {
        socket
            .incoming
            .push_back(barrier_snapshot_frame(account_key));
        socket.reads_released = true;
    }
    let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
    let (credential, claims, config, challenge) = authenticated_session_inputs(shared, account_key);
    test_authenticated_control_session(
        socket,
        shared,
        runtime,
        &config,
        &credential,
        &claims,
        challenge,
        runtime.begin_control_reconnect(),
        &mut relay_requests,
        &mut candidate_updates,
    )
    .await
}

async fn deliver_signed_value(
    runtime: &Arc<RendezvousRuntime>,
    shared: &Arc<Shared>,
    account_key: &AccountSigningKeyPair,
    state: &mut SessionState,
    sink: &mut RecordingSink,
    payload: Value,
) -> Result<(), ControlError> {
    deliver_server_message(
        runtime,
        shared,
        account_key,
        state,
        sink,
        ServerMessage::Signed(RawSignedEnvelope {
            key_id: account_key.key_id().to_string(),
            sig_hex: account_key.sign_value(&payload).unwrap(),
            payload,
        }),
    )
    .await
}

/// Most handler tests start mid-session with a fresh `SessionState`. When
/// the first frame delivered is not a registry_snapshot, seed the cursor as
/// though this session's barrier had just been applied, so that frame is
/// next in sequence instead of arriving ahead of the barrier.
fn seed_cursor_before_first_frame(state: &mut SessionState, server: &ServerMessage) {
    if state.server_cursor.expected_next.is_some() {
        return;
    }
    let server_seq = match server {
        ServerMessage::Signed(raw)
            if raw.payload.get("type").and_then(Value::as_str) != Some("registry_snapshot") =>
        {
            raw.payload.get("server_seq").and_then(Value::as_str)
        }
        ServerMessage::Refusal(refusal) => Some(refusal.server_seq.as_str()),
        ServerMessage::RelayGrant(grant) => Some(grant.server_seq.as_str()),
        _ => None,
    };
    if let Some(server_seq) = server_seq.and_then(|seq| seq.parse::<u64>().ok()) {
        state.server_cursor.expected_next = Some(server_seq);
    }
}

async fn deliver_server_message(
    runtime: &Arc<RendezvousRuntime>,
    shared: &Arc<Shared>,
    account_key: &AccountSigningKeyPair,
    state: &mut SessionState,
    sink: &mut RecordingSink,
    wire: ServerMessage,
) -> Result<(), ControlError> {
    let bytes = canonical_json(&wire).unwrap().into_bytes();
    let server = parse_server_message(&bytes).map_err(ControlError::Message)?;
    seed_cursor_before_first_frame(state, &server);
    let credential = RendezvousCredential {
        device_token: "unused-test-token".to_string(),
        account_signing_key: account_key.pin(),
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    let claims = DeviceTokenClaims {
        account_id: "account-test".to_string(),
        x25519_pubkey_hex: shared.keypair.public().to_hex(),
        token_id: "token-test".to_string(),
        token_version: "1".to_string(),
        expires_at_ms: DecimalString::new("4102444800000").unwrap(),
    };
    let config = fed_core::profile::RendezvousConfig {
        control_url: "wss://control.example/v1/ws".to_string(),
        relay_base_url: "wss://relay.example".to_string(),
        allow_insecure_relay: false,
        allow_insecure_enrollment: false,
    };
    let context = ControlSessionContext {
        shared,
        runtime,
        config: &config,
        credential: &credential,
        claims: &claims,
    };
    handle_server_message(
        sink,
        context,
        state,
        &mut PendingRelayGrants::new(),
        server,
        &bytes,
    )
    .await
}

#[test]
fn only_a_service_minted_relay_candidate_marks_a_row_dial_only() {
    let relay = registry_candidate(CandidateKind::Relay, None, 1);
    let lan = registry_candidate(CandidateKind::Lan, Some("192.168.1.44:7841"), 1);
    let public = registry_candidate(CandidateKind::Public, Some("203.0.113.7:7841"), 1);

    // The case this exists for: a mobile client that publishes nothing, so
    // the service's own relay marker is the whole row.
    assert!(
        is_dial_only_row(std::slice::from_ref(&relay)),
        "a lone relay candidate is the complete row of a peer that only dials"
    );

    // A peer that published anything is not dial-only, even while its
    // published addresses sit beside the relay marker the service always
    // adds. Without these, the predicate would exempt every peer.
    assert!(!is_dial_only_row(&[relay.clone(), lan.clone()]));
    assert!(!is_dial_only_row(&[relay, public]));
    assert!(!is_dial_only_row(std::slice::from_ref(&lan)));

    // An empty row is NOT dial-only: it is the departed-or-expired case the
    // staleness warning exists to report, and exempting it would silence
    // the signal entirely.
    assert!(
        !is_dial_only_row(&[]),
        "an empty row must stay eligible for the staleness warning"
    );
}

fn registry_candidate(kind: CandidateKind, addr: Option<&str>, generation: u64) -> Candidate {
    Candidate {
        kind,
        provenance: CandidateProvenance::Observed,
        addr: addr.map(str::to_string),
        generation: DecimalString::from(generation),
        observed_at_ms: DecimalString::new("4102444700000").unwrap(),
        expires_at_ms: DecimalString::new("4102444800000").unwrap(),
    }
}

fn registry_row(peer: PublicKey, candidates: Vec<Candidate>) -> RegistryRow {
    RegistryRow {
        x25519_pubkey_hex: peer.to_hex(),
        ed25519_pubkey_hex: "22".repeat(32),
        name: "peer".to_string(),
        platform: "test".to_string(),
        capabilities: Vec::new(),
        candidates,
        last_seen_ms: DecimalString::new("4102444700000").unwrap(),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: "enrollment-test".to_string(),
        supersession_generation: Some(DecimalString::new("2").unwrap()),
    }
}

async fn sync_pairing_capability_registry(
    f: &crate::runtime::qr_pairing_tests::Fixture,
    devices: Vec<RegistryRow>,
) {
    let inventory = crate::devices_read::fixture::InventoryFixture::with_store(
        "pairing-capability-registry",
        f.phone,
        Arc::clone(&f.store),
        Arc::clone(&f.local),
    );
    let mut state = SessionState::new();
    state.qr_binding = f.store.qr_account_binding().unwrap();
    handle_signed_payload(
        &mut RecordingSink::default(),
        &inventory.shared,
        &inventory.runtime,
        &mut state,
        SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(2),
            devices,
        }),
    )
    .await
    .unwrap();
}

fn mac_pairing_registry_row(peer: PublicKey, name: &str, serves: bool) -> RegistryRow {
    let mut row = registry_row(peer, Vec::new());
    row.name = name.into();
    row.platform = "macos".into();
    if serves {
        row.capabilities.push(FED_SERVE_CAPABILITY.into());
    }
    row
}

pub(crate) async fn deliver_paired_rename_delta(
    inventory: &crate::devices_read::fixture::InventoryFixture,
    peer: PublicKey,
    name: &str,
) {
    let delta = SignedPayload::RegistryDelta(RegistryDelta {
        server_seq: 2.into(),
        change: RegistryChange::Updated,
        device: mac_pairing_registry_row(peer, name, false),
    });
    let mut state = SessionState::new();
    // The change comes from the account that this computer is signed in to.
    state.qr_binding = inventory.shared.store.qr_account_binding().unwrap();
    deliver_signed_value(
        &inventory.runtime,
        &inventory.shared,
        &AccountSigningKeyPair::from_seed("account-rename", [23; 32]),
        &mut state,
        &mut RecordingSink::default(),
        serde_json::to_value(delta).unwrap(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn signed_registry_rename_updates_paired_computer_inventory_health_and_audit() {
    use crate::{
        devices_read::fixture::InventoryFixture,
        roster::{DeviceClass, LocalTrust},
        store::PairedDevice,
    };

    let f = crate::runtime::qr_pairing_tests::Fixture::new();
    let computer = DeviceKeypair::generate().unwrap().public();
    let unpaired = DeviceKeypair::generate().unwrap().public();
    let old_name = "Desk";
    for (peer, class) in [
        (computer, DeviceClass::Computer),
        (f.phone, DeviceClass::Phone),
        (unpaired, DeviceClass::Computer),
    ] {
        let entry = f
            .store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        crate::store::roster_cli_set_class(
            &f.path,
            peer,
            entry.roster_version,
            None,
            class.as_str(),
        )
        .unwrap();
    }
    f.store
        .edit_device_configuration(|config| {
            for (public_key, name, bind_session) in [
                (computer, old_name, "office-session"),
                (f.phone, "Phone", "phone-session"),
            ] {
                config.devices.push(PairedDevice {
                    public_key,
                    name: name.into(),
                    address: None,
                    bind_session: bind_session.into(),
                    permission_group: None,
                });
            }
            Ok(())
        })
        .unwrap();
    let inventory = InventoryFixture::with_named_peer(
        "paired-registry-rename",
        computer,
        old_name,
        f.store.clone(),
        f.local.clone(),
    );
    inventory
        .runtime
        .publish_roster_entry_startup(computer, f.store.roster_entry(computer).unwrap().unwrap());
    let health = &inventory.shared.health;
    health.set_for_peer(computer, old_name, "established");
    let name = || {
        inventory.runtime.devices_read().unwrap()["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|device| device["fingerprint"] == computer.fingerprint())
            .unwrap()["name"]
            .clone()
    };
    assert_eq!(name(), old_name);

    let key = AccountSigningKeyPair::from_seed("account-rename", [23; 32]);
    let mut state = SessionState::new();
    // The list comes from the account that this computer is signed in to.
    state.qr_binding = f.store.qr_account_binding().unwrap();
    let mut sink = RecordingSink::default();
    let mut renamed_phone = registry_row(f.phone, Vec::new());
    renamed_phone.name = "Not the stored phone name".into();
    let initial_audit = f.store.audit_len().unwrap();
    for payload in [
        SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: 1.into(),
            devices: vec![mac_pairing_registry_row(computer, old_name, false)],
        }),
        SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: 2.into(),
            change: RegistryChange::Online,
            device: mac_pairing_registry_row(computer, "Not a rename", false),
        }),
    ] {
        deliver_signed_value(
            &inventory.runtime,
            &inventory.shared,
            &key,
            &mut state,
            &mut sink,
            serde_json::to_value(payload).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(name(), old_name);
    }
    let renamed = mac_pairing_registry_row(computer, "Stu\u{200b}dio", false);
    for (seq, row) in [
        (3, renamed.clone()),
        (4, renamed),
        (5, renamed_phone),
        (6, mac_pairing_registry_row(unpaired, "Unpaired", false)),
    ] {
        let payload = SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: seq.into(),
            change: RegistryChange::Updated,
            device: row,
        });
        deliver_signed_value(
            &inventory.runtime,
            &inventory.shared,
            &key,
            &mut state,
            &mut sink,
            serde_json::to_value(payload).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(name(), "Studio");
    }
    assert_eq!(
        f.store.paired_device_name(f.phone).unwrap().as_deref(),
        Some("Phone")
    );
    assert_eq!(f.store.paired_device_name(unpaired).unwrap(), None);
    let staged = f
        .store
        .device_configuration()
        .unwrap()
        .devices
        .into_iter()
        .find(|peer| peer.public_key == computer)
        .unwrap();
    assert_eq!(
        (staged.name.as_str(), staged.bind_session.as_str()),
        ("Studio", "office-session")
    );
    health.set_for_peer(computer, old_name, "dormant");
    assert_eq!(health.snapshot()["peers"]["Studio"]["name"], "Studio");
    assert_eq!(f.store.audit_len().unwrap(), initial_audit + 1);
    let audit = crate::store::audit_cli_rows(&f.path).unwrap();
    let rename = audit
        .iter()
        .find(|event| event.decision == "followed_registry_name")
        .unwrap();
    assert_eq!(rename.peer_fingerprint, computer.fingerprint());
    assert_eq!(
        serde_json::from_str::<Value>(rename.detail.as_deref().unwrap()).unwrap(),
        serde_json::json!({"previous_name":"Desk","name":"Studio"})
    );

    // A rename made while this computer was offline arrives in the next snapshot.
    let mut state = SessionState::new();
    state.qr_binding = f.store.qr_account_binding().unwrap();
    let payload = SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: 7.into(),
        devices: vec![mac_pairing_registry_row(computer, "Workshop", false)],
    });
    deliver_signed_value(
        &inventory.runtime,
        &inventory.shared,
        &key,
        &mut state,
        &mut sink,
        serde_json::to_value(payload).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(name(), "Workshop");
    assert_eq!(f.store.audit_len().unwrap(), initial_audit + 2);
}

#[tokio::test]
async fn pairing_capability_registry_lists_serving_or_paired_computers() {
    use crate::store::PairingCandidateState::{Available, Paired};

    let f = crate::runtime::qr_pairing_tests::Fixture::new();
    let app = PublicKey::from_hex(&"21".repeat(32)).unwrap();
    let computer = PublicKey::from_hex(&"24".repeat(32)).unwrap();
    let verified = PublicKey::from_hex(&"25".repeat(32)).unwrap();
    let member = PublicKey::from_hex(&"26".repeat(32)).unwrap();
    f.store
        .roster_commit(
            verified,
            RosterEntry::local(crate::roster::LocalTrust::Verified, 0),
        )
        .unwrap();
    f.store.roster_commit(member, org_member(1, false)).unwrap();
    sync_pairing_capability_registry(
        &f,
        vec![
            mac_pairing_registry_row(app, "Alfonso", false),
            mac_pairing_registry_row(member, "Office Mac", false),
            mac_pairing_registry_row(verified, "Home Mac", false),
            mac_pairing_registry_row(computer, "Build Mac", true),
        ],
    )
    .await;

    let candidates = crate::store::rdv_cli_pairing_candidates(&f.path, f.local.public()).unwrap();
    assert!(candidates.registry_synced);
    assert_eq!(
        candidates
            .devices
            .iter()
            .map(|device| (device.public_key, device.name.as_str(), device.state))
            .collect::<Vec<_>>(),
        [
            (computer, "Build Mac", Available),
            (verified, "Home Mac", Paired),
            (member, "Office Mac", Paired),
        ],
    );
}

#[tokio::test]
async fn pairing_capability_registry_refuses_window_for_non_serving_computer() {
    let f = crate::runtime::qr_pairing_tests::Fixture::new();
    let app = PublicKey::from_hex(&"21".repeat(32)).unwrap();
    let computer = PublicKey::from_hex(&"24".repeat(32)).unwrap();
    sync_pairing_capability_registry(
        &f,
        vec![
            mac_pairing_registry_row(app, "Alfonso", false),
            mac_pairing_registry_row(computer, "Build Mac", true),
        ],
    )
    .await;

    let own = f.local.public();
    let now = unix_now_ms();
    assert_eq!(
        f.store.cpair_open(own, app, now).unwrap(),
        Err(crate::store::CpairOpenRefusal::NotAvailable),
    );
    assert!(f.store.cpair_active(now).unwrap().is_none());
    assert_eq!(
        f.store
            .cpair_open(own, computer, now)
            .unwrap()
            .unwrap()
            .target,
        computer,
    );
}

#[tokio::test]
async fn own_registry_name_follows_snapshot_delta_and_withdrawal_without_becoming_pairable() {
    let f = crate::runtime::qr_pairing_tests::Fixture::new();
    let inventory = crate::devices_read::fixture::InventoryFixture::with_store(
        "own-registry-name",
        f.phone,
        Arc::clone(&f.store),
        Arc::clone(&f.local),
    );
    let own = f.local.public();
    let binding = f.store.qr_account_binding().unwrap().unwrap();
    let mut state = SessionState::new();
    state.qr_binding = Some(binding);
    let mut sink = RecordingSink::default();
    let mut row = registry_row(own, refreshed_self_candidates(1));
    row.platform = "macos".into();
    row.name = "This\u{200b} Mac".into();
    let name = || inventory.runtime.devices_read().unwrap()["self"]["account_name"].clone();
    let configured_peer_count = inventory.runtime.peer_count();

    handle_signed_payload(
        &mut sink,
        &inventory.shared,
        &inventory.runtime,
        &mut state,
        SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![row.clone()],
        }),
    )
    .await
    .unwrap();
    assert_eq!(name(), "This Mac", "snapshot name must be display-safe");
    assert!(state.saw_self_row);
    assert_eq!(state.local_candidates, row.candidates);
    assert!(f.store.rdv_candidates(own).unwrap().is_empty());
    assert!(f.store.rdv_registry_platform(own).unwrap().is_none());
    assert!(crate::store::rdv_cli_registry_pairing_devices(&f.path)
        .unwrap()
        .is_empty());
    let candidates = crate::store::rdv_cli_pairing_candidates(&f.path, own).unwrap();
    assert!(candidates.registry_synced);
    assert!(candidates.devices.is_empty());
    assert_eq!(inventory.runtime.peer_count(), configured_peer_count);
    assert!(inventory.runtime.peer_keys(own).is_none());
    assert!(f.store.roster_get(own).unwrap().is_none());

    row.name = "Renamed Mac".into();
    for (seq, change, expected) in [
        (2, RegistryChange::Updated, serde_json::json!("Renamed Mac")),
        (3, RegistryChange::Removed, serde_json::Value::Null),
        (4, RegistryChange::Added, serde_json::json!("Renamed Mac")),
    ] {
        handle_signed_payload(
            &mut sink,
            &inventory.shared,
            &inventory.runtime,
            &mut state,
            SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(seq),
                device: row.clone(),
                change,
            }),
        )
        .await
        .unwrap();
        assert_eq!(name(), expected);
        assert!(crate::store::rdv_cli_registry_pairing_devices(&f.path)
            .unwrap()
            .is_empty());
        assert!(crate::store::rdv_cli_pairing_candidates(&f.path, own)
            .unwrap()
            .devices
            .is_empty());
    }

    assert!(
        inventory
            .runtime
            .apply_registry_snapshot_bound(&[], 5, state.qr_binding.clone())
            .await
    );
    assert_eq!(name(), serde_json::Value::Null);

    inventory
        .runtime
        .apply_registry_row_bound(
            &row,
            6,
            state.qr_binding.clone(),
            Some(RegistryChange::Updated),
        )
        .await
        .unwrap();
    assert_eq!(name(), "Renamed Mac");
    assert_eq!(f.store.rdv_own_registry_name(f.phone).unwrap(), None);
    f.store.rdv_withdraw_registry_peer(own).unwrap();
    assert_eq!(name(), serde_json::Value::Null);

    inventory
        .runtime
        .apply_registry_row_bound(
            &row,
            7,
            state.qr_binding.clone(),
            Some(RegistryChange::Updated),
        )
        .await
        .unwrap();
    f.change_account("account-b", "22");
    assert_eq!(name(), serde_json::Value::Null);
    f.store
        .qr_select_credential(Some(&f.credential), unix_now_ms())
        .unwrap();
    f.change_account("account-a", "11");
    f.seed(&[own]);
    assert_eq!(
        name(),
        serde_json::Value::Null,
        "rebinding clears the old label"
    );
}

fn initiator_peers(local: PublicKey, count: usize) -> Vec<PublicKey> {
    let mut peers = Vec::with_capacity(count);
    let mut seen = HashSet::new();
    while peers.len() < count {
        let peer = DeviceKeypair::generate().unwrap().public();
        if lower_pubkey_initiates(local, peer) && seen.insert(peer) {
            peers.push(peer);
        }
    }
    peers
}

/// Pair this computer with these devices.
fn pair_devices(shared: &Shared, runtime: &RendezvousRuntime, peers: &[PublicKey]) {
    for peer in peers {
        let entry = shared
            .store
            .roster_commit(
                *peer,
                crate::roster::RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
            )
            .unwrap();
        runtime.publish_roster_entry_startup(*peer, entry);
    }
}

fn sent_connect_requests(sink: &RecordingSink) -> Vec<ConnectRequest> {
    sink.sent
        .iter()
        .filter_map(|message| {
            let Message::Text(text) = message else {
                return None;
            };
            match parse_client_message(text.as_bytes()).unwrap() {
                ClientMessage::ConnectRequest(request) => Some(request),
                _ => None,
            }
        })
        .collect()
}

fn rate_limited_connect_refusal(server_seq: u64, of_seq: u64, retry_after_ms: u64) -> Refusal {
    Refusal {
        server_seq: DecimalString::from(server_seq),
        of_type: "connect_request".to_string(),
        of_seq: DecimalString::from(of_seq),
        code: "rate_limited".to_string(),
        message: "source rate limit exceeded".to_string(),
        retry_after_ms: Some(DecimalString::from(retry_after_ms)),
    }
}

struct FakeConnectServer {
    source_tokens: usize,
    offers: HashMap<PublicKey, ConnectOffer>,
}

impl FakeConnectServer {
    fn with_source_tokens(source_tokens: usize) -> Self {
        Self {
            source_tokens,
            offers: HashMap::new(),
        }
    }

    fn handle_request(
        &mut self,
        from: PublicKey,
        request: &ConnectRequest,
        refusal_server_seq: u64,
    ) -> Result<(), Box<Refusal>> {
        if self.source_tokens == 0 {
            return Err(Box::new(rate_limited_connect_refusal(
                refusal_server_seq,
                request.seq.parse_u64().unwrap(),
                6_000,
            )));
        }
        self.source_tokens -= 1;
        let target = PublicKey::from_hex(&request.to).unwrap();
        self.offers.insert(
            target,
            ConnectOffer {
                server_seq: DecimalString::from(1),
                from: from.to_hex(),
                candidates: Vec::new(),
                offer_nonce: request.offer_nonce.clone(),
                snapshot_hash: "00".repeat(32),
                issued_at_ms: DecimalString::from(1_000),
                expires_at_ms: DecimalString::from(31_000),
            },
        );
        Ok(())
    }
}

fn refreshed_self_candidates(generation: u64) -> Vec<Candidate> {
    let mut lan = registry_candidate(CandidateKind::Lan, Some("192.168.1.70:7841"), generation);
    lan.provenance = CandidateProvenance::SelfReported;
    vec![
        lan,
        registry_candidate(CandidateKind::Public, Some("203.0.113.70:7841"), generation),
        registry_candidate(CandidateKind::Relay, None, generation),
    ]
}

async fn deliver_self_delta(
    runtime: &Arc<RendezvousRuntime>,
    shared: &Arc<Shared>,
    state: &mut SessionState,
    sink: &mut RecordingSink,
    candidates: Vec<Candidate>,
) {
    deliver_payload(
        runtime,
        shared,
        state,
        sink,
        SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::new("1").unwrap(),
            device: registry_row(shared.keypair.public(), candidates),
            change: RegistryChange::Updated,
        }),
    )
    .await;
}

fn sent_connect_accept(sink: &RecordingSink) -> ConnectAccept {
    assert_eq!(sink.sent.len(), 1);
    let Message::Text(text) = &sink.sent[0] else {
        panic!("connect_accept must be sent as text");
    };
    match parse_client_message(text.as_bytes()).unwrap() {
        ClientMessage::ConnectAccept(accept) => accept,
        other => panic!("expected connect_accept, got {other:?}"),
    }
}

fn connect_offer(peer: PublicKey, candidates: Vec<Candidate>) -> SignedPayload {
    SignedPayload::ConnectOffer(ConnectOffer {
        server_seq: DecimalString::new("2").unwrap(),
        from: peer.to_hex(),
        candidates,
        offer_nonce: "00112233445566778899aabbccddeeff".to_string(),
        snapshot_hash: "11".repeat(32),
        issued_at_ms: DecimalString::new("4102444700000").unwrap(),
        expires_at_ms: DecimalString::new("4102444800000").unwrap(),
    })
}

async fn deliver_payload(
    runtime: &Arc<RendezvousRuntime>,
    shared: &Arc<Shared>,
    state: &mut SessionState,
    sink: &mut RecordingSink,
    payload: SignedPayload,
) {
    handle_signed_payload(sink, shared, runtime, state, payload)
        .await
        .unwrap();
}

fn signed_raw(account_key: &AccountSigningKeyPair, payload: Value) -> (RawSignedEnvelope, Vec<u8>) {
    let raw = RawSignedEnvelope {
        key_id: account_key.key_id().to_string(),
        sig_hex: account_key.sign_value(&payload).unwrap(),
        payload,
    };
    let bytes = canonical_json(&ServerMessage::Signed(raw.clone()))
        .unwrap()
        .into_bytes();
    (raw, bytes)
}

#[tokio::test]
async fn computer_added_vectors_authenticate_and_get_receipts_without_a_statement_fetch() {
    use serde_json::json;

    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/computer-approval-v1/control.json"
    ))
    .unwrap();
    let pin: AccountSigningKeyPin =
        serde_json::from_value(vectors["account_signing_key"].clone()).unwrap();
    let computer = DeviceKeypair::generate().unwrap().public();
    let inventory = crate::devices_read::fixture::InventoryFixture::new("added-notices", computer);
    inventory
        .shared
        .store
        .set_enrollment_fields(&[
            ("account_id", json!("01K00000000000000000000013")),
            ("account_signing_key", json!(pin)),
        ])
        .unwrap();
    let mut state = SessionState::new();
    state.qr_binding = inventory.shared.store.qr_account_binding().unwrap();
    let mut sink = RecordingSink::default();
    let _hello = state.next_seq().unwrap();
    let _candidates = state.next_seq().unwrap();
    for frame in vectors["frames"].as_array().unwrap() {
        let bytes = frame["frame"].as_str().unwrap().as_bytes();
        let ServerMessage::Signed(raw) = parse_server_message(bytes).unwrap() else {
            panic!("expected a signed frame");
        };
        // The two service examples are from different sequence baselines.
        state.server_cursor.expected_next =
            Some(raw.payload["server_seq"].as_str().unwrap().parse().unwrap());
        let signed = authenticate_signed_payload(
            &pin,
            &mut state,
            raw,
            bytes,
            false,
            parse_strict_signed_payload,
        )
        .unwrap()
        .unwrap();
        deliver_payload(
            &inventory.runtime,
            &inventory.shared,
            &mut state,
            &mut sink,
            signed.payload,
        )
        .await;
        let ack: Value = serde_json::from_str(sink.sent.pop().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(ack, frame["acknowledgement"]);
    }

    let key = AccountSigningKeyPair::from_seed("computer-added-future-shape", [37; 32]);
    let first: Value =
        serde_json::from_str(vectors["frames"][0]["frame"].as_str().unwrap()).unwrap();
    let mut extended = first["payload"].clone();
    extended["future"] = json!(true);
    extended["add"]["future"] = json!(["extra"]);
    extended["add"]["approved_by"]["future"] = json!({"extra": "17"});
    extended["add"]["network"] = json!("future_network");
    // The local delay is from the statement, not from either time here.
    extended["add"]["works_at_ms"] = json!("1798743414086");
    for (server_seq, ack_seq, addition) in
        [("1000002", "5", "ready"), ("1000003", "6", "future_state")]
    {
        extended["server_seq"] = json!(server_seq);
        extended["add"]["state"] = json!(addition);
        let (raw, bytes) = signed_raw(&key, extended.clone());
        let signed = authenticate_signed_payload(
            &key.pin(),
            &mut state,
            raw,
            &bytes,
            false,
            parse_strict_signed_payload,
        )
        .unwrap()
        .unwrap();
        deliver_payload(
            &inventory.runtime,
            &inventory.shared,
            &mut state,
            &mut sink,
            signed.payload,
        )
        .await;
        let ack: Value = serde_json::from_str(sink.sent.pop().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(
            ack,
            json!({"type":"computer_added_ack", "seq":ack_seq, "notice_id":extended["notice_id"]})
        );
    }
    let (raw, bytes) = signed_raw(
        &key,
        json!({"type":"computer_added", "server_seq":"1000004", "future": {}}),
    );
    assert!(authenticate_signed_payload(
        &key.pin(),
        &mut state,
        raw,
        &bytes,
        false,
        parse_strict_signed_payload
    )
    .unwrap()
    .is_none());
    assert_eq!(state.server_cursor.expected_next, Some(1_000_005));
}

#[test]
fn authenticated_signed_payload_parses_once_and_carries_join_event_id() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [31; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();
    let payload = serde_json::to_value(SignedPayload::DeviceJoined(DeviceJoined {
        server_seq: DecimalString::from(1),
        device: registry_row(peer, Vec::new()),
        issued_at_ms: DecimalString::new("4102444700000").unwrap(),
        join_event_id: "join-event-parse-once".to_string(),
    }))
    .unwrap();
    let (_, bytes) = signed_raw(&account_key, payload);
    let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
        panic!("expected signed device_joined");
    };
    let parse_count = Cell::new(0);
    let mut state = SessionState::new();
    // As if this session's barrier snapshot had been applied at seq 0.
    state.server_cursor.expected_next = Some(1);

    let authenticated = authenticate_signed_payload(
        &account_key.pin(),
        &mut state,
        raw,
        &bytes,
        false,
        |value| {
            parse_count.set(parse_count.get() + 1);
            parse_strict_signed_payload(value)
        },
    )
    .unwrap()
    .unwrap();

    assert_eq!(parse_count.get(), 1);
    assert!(matches!(
        authenticated.payload,
        SignedPayload::DeviceJoined(ref joined) if joined.join_event_id == "join-event-parse-once"
    ));
}

/// A wrong `key_id` must reach the LOCKOUT, not the generic protocol error.
///
/// The sibling test below proves a bad SIGNATURE refuses. This proves the
/// refusal keeps its IDENTITY, which is a separate property and the one that
/// carries the rdv-wire §2.2 behaviour: `AccountKeyMismatch` drives
/// `account_key_mismatch` lockout -- the control loop RETURNS, stops acting
/// on all cloud-delivered state for the account, and requires an interactive
/// reset. Every other `ControlError` is transient: log, mark unreachable,
/// reconnect with backoff.
///
/// So collapsing this arm into `ControlError::Protocol` would turn a
/// permanent, loud, spec-mandated lockout into a reconnect loop that retries
/// against a substituted account key forever. Found unfenced by
/// effect-deletion: rewriting the arm to `Protocol` left all 495 tests green.
#[test]
fn wrong_account_key_id_locks_out_rather_than_failing_generically() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [34; 32]);
    let payload = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(1),
        devices: Vec::new(),
    }))
    .unwrap();
    let (mut raw, _) = signed_raw(&account_key, payload);
    // A DIFFERENT key_id, with the signature left genuine: the envelope is
    // well-formed and only the key identity disagrees, which is exactly the
    // substituted-key case §2.2 describes.
    raw.key_id = "ffffffffffffffff".into();
    let bytes = canonical_json(&ServerMessage::Signed(raw.clone()))
        .unwrap()
        .into_bytes();
    let mut state = SessionState::new();

    let result = authenticate_signed_payload(
        &account_key.pin(),
        &mut state,
        raw,
        &bytes,
        false,
        parse_strict_signed_payload,
    );

    // Describe the outcome without requiring Debug on the success type,
    // which is not derived and is not worth widening for a test.
    let outcome = match &result {
        Err(ControlError::AccountKeyMismatch) => "AccountKeyMismatch".to_string(),
        Err(other) => format!("other error: {other}"),
        Ok(_) => "ACCEPTED".to_string(),
    };
    assert!(
        matches!(result, Err(ControlError::AccountKeyMismatch)),
        "a mismatched key_id must surface as AccountKeyMismatch so the control \
         loop enters lockout; a generic Protocol error would retry forever \
         against a substituted key. Got {outcome}"
    );

    // Positive control: the same envelope under its real key_id authenticates,
    // so the assertion above is not satisfied by a verifier that refuses
    // everything.
    let (good, _) = signed_raw(
        &account_key,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: Vec::new(),
        }))
        .unwrap(),
    );
    let good_bytes = canonical_json(&ServerMessage::Signed(good.clone()))
        .unwrap()
        .into_bytes();
    let mut fresh = SessionState::new();
    assert!(
        authenticate_signed_payload(
            &account_key.pin(),
            &mut fresh,
            good,
            &good_bytes,
            false,
            parse_strict_signed_payload,
        )
        .is_ok(),
        "a correctly keyed envelope must still authenticate"
    );
}

#[test]
fn invalid_signature_prevents_typed_parse_and_cursor_mutation() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [32; 32]);
    let payload = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(1),
        devices: Vec::new(),
    }))
    .unwrap();
    let (mut raw, _) = signed_raw(&account_key, payload);
    raw.sig_hex = "00".repeat(64);
    let bytes = canonical_json(&ServerMessage::Signed(raw.clone()))
        .unwrap()
        .into_bytes();
    let parse_count = Cell::new(0);
    let mut state = SessionState::new();

    let result = authenticate_signed_payload(
        &account_key.pin(),
        &mut state,
        raw,
        &bytes,
        false,
        |value| {
            parse_count.set(parse_count.get() + 1);
            parse_strict_signed_payload(value)
        },
    );

    // A bad signature is its own error kind, counted towards a refusal on
    // health, not a generic protocol fault.
    assert!(matches!(result, Err(ControlError::BadSignature(_))));
    assert_eq!(parse_count.get(), 0);
    assert_eq!(state.server_cursor.expected_next, None);
    assert!(state.server_cursor.seen.is_empty());
}

#[tokio::test]
async fn oversized_snapshot_row_is_dropped_and_valid_rows_are_applied() {
    let (root, shared, runtime) = test_runtime("snapshot-row-tolerance");
    let account_key = AccountSigningKeyPair::from_seed("snapshot-row-tolerance", [35; 32]);
    let oversized_peer = DeviceKeypair::generate().unwrap().public();
    let valid_peer = DeviceKeypair::generate().unwrap().public();
    let oversized_addresses = (1..=MAX_PUBLIC_CANDIDATES + 1)
        .map(|octet| format!("203.0.113.{octet}:7841"))
        .collect::<Vec<_>>();
    let oversized = registry_row(
        oversized_peer,
        oversized_addresses
            .iter()
            .enumerate()
            .map(|(index, address)| {
                registry_candidate(CandidateKind::Public, Some(address), (index + 1) as u64)
            })
            .collect(),
    );
    let valid = registry_row(
        valid_peer,
        vec![registry_candidate(
            CandidateKind::Public,
            Some("203.0.113.20:7841"),
            1,
        )],
    );
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![oversized, valid.clone()],
        }))
        .unwrap(),
    )
    .await
    .unwrap();

    assert_eq!(
        shared.store.rdv_candidates(valid_peer).unwrap(),
        valid.candidates
    );
    assert!(shared
        .store
        .rdv_candidates(oversized_peer)
        .unwrap()
        .is_empty());
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn malformed_signed_payload_is_rejected_by_single_post_signature_parse() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [33; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut payload = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(1),
        devices: vec![registry_row(peer, Vec::new())],
    }))
    .unwrap();
    payload["devices"][0]
        .as_object_mut()
        .unwrap()
        .remove("name");
    let (_, bytes) = signed_raw(&account_key, payload);
    let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
        panic!("outer parser must retain the signed envelope");
    };
    let parse_count = Cell::new(0);
    let mut state = SessionState::new();

    let result = authenticate_signed_payload(
        &account_key.pin(),
        &mut state,
        raw,
        &bytes,
        false,
        |value| {
            parse_count.set(parse_count.get() + 1);
            parse_control_signed_payload(value)
        },
    );

    assert!(matches!(
        result,
        Err(ControlError::SignedPayloadParse(MessageError::Serde(message))) if message.contains("decode signed payload")
    ));
    assert_eq!(parse_count.get(), 1);
    assert_eq!(state.server_cursor.expected_next, Some(2));
}

#[tokio::test]
async fn epoch_push_control_handler_publishes_latch_before_commit() {
    let (root, shared, runtime) = test_runtime("epoch-push-handler-latch");
    let peer = shared.keypair.public();
    let member = RosterEntry {
        provenance: Provenance::OrgGrant(OrgMembership::Member),
        roster_version: 1,
        device_epoch: 0,
        org: Some("org".into()),
        account: Some("account-test".into()),
        membership_epoch: Some(1),
        grant_ref: Some("grant-1".into()),
        session_assertion_anchor_ms: Some(unix_now_ms()),
        reenrollment_enrollment_id: None,
        resync_required: false,
        device_class: None,
        gone_from_account: false,
    };
    let member = shared.store.roster_commit(peer, member).unwrap();
    shared.roster.publish(peer, member);

    let (observed_tx, observed_rx) = std::sync::mpsc::channel();
    let roster = Arc::clone(&shared.roster);
    let local_membership = Arc::clone(&shared.local_membership);
    shared
        .store
        .fault_hooks()
        .arm_callback(FaultPoint::RosterCommit, move || {
            observed_tx
                .send((
                    roster.effective_verified(peer),
                    local_membership.allows_new(),
                ))
                .unwrap();
        });

    let account_key = AccountSigningKeyPair::from_seed("epoch-push-test", [7u8; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    let mut payload = serde_json::to_value(SignedPayload::EpochPush(EpochPush {
        jws: compact_epoch_push_jws("org", "account-test", 2, "revoked"),
    }))
    .unwrap();
    payload
        .as_object_mut()
        .unwrap()
        .insert("server_seq".into(), serde_json::json!("1"));
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        payload,
    )
    .await
    .unwrap();

    assert_eq!(
        observed_rx.recv_timeout(Duration::from_secs(30)).unwrap(),
        (false, false),
        "the control-handler commit hook must observe both local latches already published"
    );
    timeout(Duration::from_secs(30), async {
        loop {
            if matches!(
                shared.store.roster_entry(peer).unwrap().unwrap().provenance,
                Provenance::OrgGrant(OrgMembership::Suspended)
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("durable retry did not preserve the handler latch");
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn local_epoch_push_latches_shared_gate_without_tombstoning_remote_authority() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("local-membership-authority", Some((peer, true)));
    assert!(shared.local_membership.allows_new());
    assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));

    assert_eq!(
        runtime
            .apply_epoch_push(
                shared.keypair.public(),
                EpochPushClaims {
                    org: "org".into(),
                    account: "account".into(),
                    new_epoch: 7,
                    reason: EpochPushReason::Revoked,
                },
            )
            .await,
        EpochPushDisposition::Applied
    );
    assert!(!shared.local_membership.allows_new());
    let generation = shared.local_membership.generation();
    assert_eq!(
        runtime
            .apply_epoch_push(
                shared.keypair.public(),
                EpochPushClaims {
                    org: "org".into(),
                    account: "account".into(),
                    new_epoch: 7,
                    reason: EpochPushReason::Revoked,
                },
            )
            .await,
        EpochPushDisposition::Idempotent
    );
    assert_eq!(shared.local_membership.generation(), generation);
    assert_eq!(runtime.new_session_allowed_for_test(peer), Some(false));
    assert!(runtime.effective_verified(peer).unwrap());
    assert!(!shared
        .store
        .rdv_is_tombstoned(peer)
        .expect("remote tombstone lookup"));
    assert_eq!(
        runtime
            .apply_epoch_push(
                shared.keypair.public(),
                EpochPushClaims {
                    org: "org".into(),
                    account: "account".into(),
                    new_epoch: 8,
                    reason: EpochPushReason::Compromised,
                },
            )
            .await,
        EpochPushDisposition::Applied
    );
    assert!(shared.local_membership.gate().hard_fenced);
    assert!(!shared
        .store
        .rdv_is_tombstoned(peer)
        .expect("remote tombstone lookup after local compromise"));
    assert!(matches!(
        shared
            .store
            .roster_entry(shared.keypair.public())
            .unwrap()
            .unwrap()
            .provenance,
        Provenance::OrgGrant(OrgMembership::Tombstoned)
    ));
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn local_dissolution_can_be_replaced_by_newer_member_epoch() {
    let (root, shared, runtime) = test_runtime("local-dissolution-replacement");
    let local = shared.keypair.public();
    assert_eq!(
        runtime
            .apply_epoch_push(
                local,
                EpochPushClaims {
                    org: "org".into(),
                    account: "account".into(),
                    new_epoch: 3,
                    reason: EpochPushReason::OrgDissolved,
                },
            )
            .await,
        EpochPushDisposition::Applied
    );
    assert!(!shared.local_membership.allows_new());
    assert_eq!(
        runtime
            .ingest_org_grant(
                local,
                "org".into(),
                "account".into(),
                4,
                "grant-4".into(),
                unix_now_ms(),
            )
            .await,
        EpochPushDisposition::Applied
    );
    assert!(shared.local_membership.allows_new());
    assert!(matches!(
        shared.local_membership.snapshot().entry.unwrap().provenance,
        Provenance::OrgGrant(OrgMembership::Member)
    ));
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

fn compact_epoch_push_jws(org: &str, account: &str, epoch: u64, reason: &str) -> String {
    let payload = serde_json::json!({
        "typ": "epoch_push",
        "org": org,
        "account": account,
        "new_epoch": epoch.to_string(),
        "reason": reason,
    });
    let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    format!("e30.{encoded}.sig")
}

#[tokio::test]
async fn unverified_offer_without_window_is_silent_and_side_effect_free() {
    let (root, shared, runtime) = test_runtime("offer-window-closed");
    let peer = DeviceKeypair::generate().unwrap().public();
    runtime
        .apply_registry_row(&registry_row(peer, vec![]), 0)
        .await
        .unwrap();
    let offered = registry_candidate(CandidateKind::Public, Some("203.0.113.8:7841"), 2);
    let self_candidates = refreshed_self_candidates(7);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_self_delta(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        self_candidates.clone(),
    )
    .await;
    assert_eq!(state.local_candidates, self_candidates);

    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(peer, vec![offered]),
    )
    .await;

    assert!(sink.sent.is_empty(), "drop-quietly must emit no wire frame");
    assert_eq!(runtime.live_candidate_application_count(), 0);
    assert!(shared.store.rdv_candidates(peer).unwrap().is_empty());
    assert_eq!(shared.health.snapshot()["unverified_offers_dropped"], 1);
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn unverified_connect_accepted_without_window_has_no_candidate_side_effect() {
    let (root, shared, runtime) = test_runtime("accepted-window-closed");
    let peer = DeviceKeypair::generate().unwrap().public();
    runtime
        .apply_registry_row(&registry_row(peer, vec![]), 0)
        .await
        .unwrap();
    let mut state = SessionState::new();
    state.record_connect_request(peer, 1, "ab".repeat(16));
    let mut sink = RecordingSink::default();
    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        SignedPayload::ConnectAccepted(ConnectAccepted {
            from: peer.to_hex(),
            server_seq: DecimalString::new("1").unwrap(),
            issued_at_ms: DecimalString::new("1").unwrap(),
            candidates: vec![registry_candidate(
                CandidateKind::Public,
                Some("203.0.113.8:7841"),
                2,
            )],
            offer_nonce: "ab".repeat(16),
        }),
    )
    .await;
    assert_eq!(
        runtime.live_candidate_application_count(),
        0,
        "unverified accepted must not change candidates outside a pairing window"
    );
    assert!(sink.sent.is_empty());
    assert!(
        state.requested.is_empty(),
        "expired approval cannot leave an outstanding retry"
    );
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn full_peer_candidate_queue_does_not_stall_control_pongs_or_other_peer() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let other = DeviceKeypair::generate().unwrap().public();
    let key = AccountSigningKeyPair::from_seed("account-test", [10; 32]);
    let (root, shared, old_runtime) = test_runtime_with_peer("candidate-full", Some((peer, true)));
    drop(old_runtime);
    let (mut peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    for _ in 0..16 {
        runtime.apply_live_candidates(peer, vec![]).await;
    }
    let first = registry_candidate(CandidateKind::Public, Some("203.0.113.8:7841"), 2);
    let latest = registry_candidate(CandidateKind::Public, Some("203.0.113.9:7841"), 3);
    let signed_text = |payload: SignedPayload| {
        Message::Text(
            serde_json::to_string(&ServerMessage::Signed(
                SignedEnvelope::sign(payload, &key)
                    .unwrap()
                    .to_raw()
                    .unwrap(),
            ))
            .unwrap()
            .into(),
        )
    };
    // The session's barrier snapshot comes first, then two offers from the
    // verified peer. Offers rather than accepts: an accept is applied only
    // when it answers a request this session sent, and these replayed
    // frames cannot know that request's random nonce.
    let barrier = signed_text(SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(1),
        devices: vec![registry_row(peer, Vec::new())],
    }));
    let frames = std::iter::once(barrier)
        .chain(
            [first.clone(), latest.clone()]
                .into_iter()
                .enumerate()
                .map(|(i, candidate)| {
                    let SignedPayload::ConnectOffer(mut offer) =
                        connect_offer(peer, vec![candidate])
                    else {
                        unreachable!("connect_offer builds an offer")
                    };
                    offer.server_seq = DecimalString::from(i as u64 + 2);
                    signed_text(SignedPayload::ConnectOffer(offer))
                }),
        )
        .chain([
            Message::Pong(Vec::new().into()),
            Message::Text(
                serde_json::to_string(&signed_tombstone_at_seq(&key, other, 4))
                    .unwrap()
                    .into(),
            ),
        ])
        .collect();
    let task = tokio::spawn({
        let shared = Arc::clone(&shared);
        let runtime = Arc::clone(&runtime);
        async move {
            let mut socket = ScriptedControlSocket::replay(frames);
            socket.close_when_drained = false;
            run_liveness_session(&mut socket, &shared, &runtime, &key).await
        }
    });
    timeout(Duration::from_secs(30), async {
        while !shared.store.rdv_is_tombstoned(other).unwrap() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("full peer queue must not stall buffered Pong and another peer's tombstone");
    assert_eq!(peers[0].drain_live_candidates_for_test(), vec![vec![]; 16]);
    let updates = timeout(Duration::from_secs(30), async {
        loop {
            let updates = peers[0].drain_live_candidates_for_test();
            if !updates.is_empty() {
                break updates;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("latest candidates must arrive after the peer queue frees");
    assert_eq!(
        updates,
        vec![vec![latest]],
        "recover latest candidates, never stale intermediate sets"
    );
    task.abort();
    let _ = task.await;
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn full_peer_offer_is_not_accepted_before_candidate_handoff() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, old_runtime) = test_runtime_with_peer("offer-full", Some((peer, true)));
    drop(old_runtime);
    let (mut peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    for _ in 0..16 {
        runtime.apply_live_candidates(peer, vec![]).await;
    }
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    let latest = vec![registry_candidate(
        CandidateKind::Public,
        Some("203.0.113.9:7841"),
        3,
    )];
    timeout(
        Duration::from_secs(30),
        deliver_payload(
            &runtime,
            &shared,
            &mut state,
            &mut sink,
            connect_offer(peer, latest.clone()),
        ),
    )
    .await
    .expect("full candidate queue must not park an offer handler");
    assert!(
        sink.sent.is_empty(),
        "do not accept an offer before handing off its candidates"
    );
    peers[0].drain_live_candidates_for_test();
    flush_pending_candidates(&mut sink, &shared, &runtime, &mut state, peer)
        .await
        .unwrap();
    assert_eq!(peers[0].drain_live_candidates_for_test(), vec![latest]);
    assert!(matches!(
        parse_client_message(&message_bytes(sink.sent.pop().unwrap()).unwrap()).unwrap(),
        ClientMessage::ConnectAccept(_)
    ));
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn live_pairing_window_is_read_per_offer_without_reconnect() {
    let (root, shared, runtime) = test_runtime("offer-window-open");
    let peer = DeviceKeypair::generate().unwrap().public();
    runtime
        .apply_registry_row(&registry_row(peer, vec![]), 0)
        .await
        .unwrap();
    rdv_cli_upsert_pairing_window(
        &root.join("store.db"),
        peer,
        unix_now_ms().saturating_add(60_000),
    )
    .unwrap();
    let self_candidates = refreshed_self_candidates(8);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_self_delta(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        self_candidates.clone(),
    )
    .await;

    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(
            peer,
            vec![registry_candidate(
                CandidateKind::Public,
                Some("203.0.113.9:7841"),
                2,
            )],
        ),
    )
    .await;

    assert_eq!(sent_connect_accept(&sink).candidates, self_candidates);
    assert_eq!(runtime.live_candidate_application_count(), 1);
    assert_eq!(shared.health.snapshot()["unverified_offers_dropped"], 0);
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn connect_offer_refreshes_only_sender_and_reconciles_cli_authority_changes() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("offer-targeted-roster", Some((peer, false)));
    let pending = shared
        .store
        .roster_commit(
            peer,
            RosterEntry::local(crate::roster::LocalTrust::Pending, 0),
        )
        .unwrap();
    assert_eq!(pending.roster_version, 1);
    // Grants trust through the ceremony the operator CLI runs, rather than
    // through a shortcut that reaches the same conditional update without a
    // pairing window. A setup helper that can grant permanent trust with no
    // live window is the thing the ceremony exists to prevent, so the test
    // tree should not keep one available.
    rdv_cli_begin_pairing_ceremony(
        &root.join("store.db"),
        peer,
        unix_now_ms().saturating_add(60_000),
    )
    .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony(&root.join("store.db"), peer).unwrap(),
        RdvPairingConfirmationOutcome::Granted,
    );

    let account_key = AccountSigningKeyPair::from_seed("offer-targeted-roster", [19u8; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    let reads_before_grant = shared.store.roster_read_counts();
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(connect_offer(peer, Vec::new())).unwrap(),
    )
    .await
    .unwrap();

    assert_eq!(
        shared.store.roster_read_counts(),
        (reads_before_grant.0, reads_before_grant.1 + 1),
        "an offer must use one indexed sender lookup and no full-roster scan"
    );
    assert_eq!(runtime.effective_verified(peer), Some(true));
    assert_eq!(
        sent_connect_accept(&sink).offer_nonce,
        "00112233445566778899aabbccddeeff"
    );

    let mut downgraded = pending;
    downgraded.provenance = Provenance::Local(crate::roster::LocalTrust::Pending);
    shared.store.roster_commit(peer, downgraded).unwrap();
    sink.sent.clear();
    let reads_before_downgrade = shared.store.roster_read_counts();
    // The next frame of the same session carries the next server_seq.
    let SignedPayload::ConnectOffer(mut next_offer) = connect_offer(peer, Vec::new()) else {
        unreachable!("connect_offer builds an offer")
    };
    next_offer.server_seq = DecimalString::from(3);
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::ConnectOffer(next_offer)).unwrap(),
    )
    .await
    .unwrap();

    assert_eq!(
        shared.store.roster_read_counts(),
        (reads_before_downgrade.0, reads_before_downgrade.1 + 1),
        "a sender downgrade must also reconcile through one indexed lookup"
    );
    assert_eq!(runtime.effective_verified(peer), Some(false));
    assert!(
        sink.sent.is_empty(),
        "the downgraded sender must not be accepted"
    );

    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn connect_offer_point_refresh_withdraws_retired_peer() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("offer-retired-roster", Some((peer, true)));
    shared.store.roster_delete(peer).unwrap();
    let account_key = AccountSigningKeyPair::from_seed("offer-retired-roster", [20u8; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(connect_offer(peer, Vec::new())).unwrap(),
    )
    .await
    .unwrap();

    assert!(
        sink.sent.is_empty(),
        "an offer from a peer whose roster row vanished must be refused"
    );
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn connect_offer_roster_read_error_retains_current_admission() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("offer-roster-read-error", Some((peer, true)));
    shared.store.fault_hooks().arm(FaultPoint::RosterRead);
    let account_key = AccountSigningKeyPair::from_seed("offer-roster-read-error", [21u8; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(connect_offer(peer, Vec::new())).unwrap(),
    )
    .await
    .unwrap();

    assert_eq!(
        sent_connect_accept(&sink).offer_nonce,
        "00112233445566778899aabbccddeeff",
        "a roster read error must retain the current admission authority"
    );
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn org_resync_bulk_publishes_returned_rows_without_full_roster_reload() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("resync-bulk-publication", Some((peer, false)));
    let before = shared
        .store
        .roster_commit(
            peer,
            RosterEntry {
                provenance: Provenance::OrgGrant(OrgMembership::Member),
                roster_version: 0,
                device_epoch: 1,
                org: Some("org".into()),
                account: Some("account".into()),
                membership_epoch: Some(1),
                grant_ref: Some("grant".into()),
                session_assertion_anchor_ms: Some(unix_now_ms()),
                reenrollment_enrollment_id: None,
                resync_required: false,
                device_class: None,
                gone_from_account: false,
            },
        )
        .unwrap();
    let reads_before = shared.store.roster_read_counts();

    let generation = runtime.begin_control_reconnect();
    runtime.mark_org_resync_required(generation).await.unwrap();

    let marked = shared.store.roster_entry(peer).unwrap().unwrap();
    assert!(marked.resync_required);
    assert_eq!(marked.roster_version, before.roster_version + 1);
    assert_eq!(shared.roster.entry(peer), Some(marked.clone()));
    assert_eq!(shared.store.roster_read_counts().0, reads_before.0);

    runtime.confirm_bundle_freshness(generation).await.unwrap();

    let cleared = shared.store.roster_entry(peer).unwrap().unwrap();
    assert!(!cleared.resync_required);
    assert_eq!(cleared.roster_version, marked.roster_version + 1);
    assert_eq!(shared.roster.entry(peer), Some(cleared));
    assert_eq!(shared.store.roster_read_counts().0, reads_before.0);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn failed_reconnect_mark_keeps_all_org_admission_closed_and_tears_down() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let store_only_peer = DeviceKeypair::generate().unwrap().public();
    let local_peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("resync-failure-backstop", Some((peer, false)));

    let mut member = org_member(1, false);
    member.roster_version = 2;
    let member = shared.store.roster_commit(peer, member).unwrap();
    runtime.refresh_roster_entry_from_store(peer).await;
    assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));

    let generation = runtime.begin_control_reconnect();
    assert_eq!(runtime.new_session_allowed_for_test(peer), Some(false));

    // This identity appears only in the durable store after the generation
    // backstop is active; it must not escape through a missing map entry.
    let store_only = shared
        .store
        .roster_commit(store_only_peer, org_member(1, false))
        .unwrap();
    shared
        .store
        .fault_hooks()
        .arm(FaultPoint::BeforeRosterResyncBulkCommit);
    let result = commit_reconnect_resync(&runtime, generation).await;
    assert!(matches!(result, Err(ControlError::RosterResyncNotDurable)));
    assert!(
        !shared
            .store
            .roster_entry(peer)
            .unwrap()
            .unwrap()
            .resync_required
    );

    // The failed write and ordinary stale publication cannot reopen either
    // a loaded admission or an identity that was store-only during marking.
    runtime.refresh_roster_entry_from_store(peer).await;
    assert!(!shared.roster.org_session_admission_fresh(
        store_only_peer,
        &store_only,
        unix_now_ms(),
    ));
    shared.roster.publish(store_only_peer, store_only.clone());
    assert_eq!(runtime.new_session_allowed_for_test(peer), Some(false));
    assert!(!shared.roster.org_session_admission_fresh(
        store_only_peer,
        &store_only,
        unix_now_ms(),
    ));

    // The overlay is only a new-session backstop: established authority
    // remains verified and therefore keeps its assertion-grace behavior.
    assert_eq!(runtime.effective_verified(peer), Some(true));
    assert!(shared.roster.org_session_admission_fresh(
        local_peer,
        &RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
        unix_now_ms(),
    ));
    assert_eq!(shared.roster.entry(peer), Some(member));

    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn reconnect_freshness_clears_per_peer_for_push_and_all_peers_for_bundle() {
    let peer_one = DeviceKeypair::generate().unwrap().public();
    let peer_two = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime("resync-generation-clearing");
    for peer in [peer_one, peer_two] {
        let entry = shared
            .store
            .roster_commit(peer, org_member(1, false))
            .unwrap();
        shared.roster.publish(peer, entry);
    }

    let generation = runtime.begin_control_reconnect();
    runtime.mark_org_resync_required(generation).await.unwrap();
    for peer in [peer_one, peer_two] {
        let entry = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(!shared
            .roster
            .org_session_admission_fresh(peer, &entry, unix_now_ms(),));
    }

    assert_eq!(
        runtime
            .apply_epoch_push(
                peer_one,
                fed_core::rdv::EpochPushClaims {
                    org: "org".into(),
                    account: "account".into(),
                    new_epoch: 1,
                    reason: fed_core::rdv::EpochPushReason::Revoked,
                },
            )
            .await,
        crate::runtime::EpochPushDisposition::Idempotent
    );
    let peer_one_entry = shared.store.roster_entry(peer_one).unwrap().unwrap();
    let peer_two_entry = shared.store.roster_entry(peer_two).unwrap().unwrap();
    assert!(shared
        .roster
        .org_session_admission_fresh(peer_one, &peer_one_entry, unix_now_ms(),));
    assert!(!shared
        .roster
        .org_session_admission_fresh(peer_two, &peer_two_entry, unix_now_ms(),));

    runtime.confirm_bundle_freshness(generation).await.unwrap();
    for peer in [peer_one, peer_two] {
        let entry = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(shared
            .roster
            .org_session_admission_fresh(peer, &entry, unix_now_ms(),));
    }

    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn verified_static_peer_bypasses_pairing_window() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime_with_peer("offer-verified", Some((peer, true)));
    let self_candidates = refreshed_self_candidates(9);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_self_delta(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        self_candidates.clone(),
    )
    .await;

    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(peer, vec![]),
    )
    .await;

    assert_eq!(sent_connect_accept(&sink).candidates, self_candidates);
    assert_eq!(runtime.live_candidate_application_count(), 1);
    assert_eq!(shared.health.snapshot()["unverified_offers_dropped"], 0);
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn connect_accept_waits_for_the_echoed_row() {
    // Startup shape: the first advertisement is in flight while an offer
    // arrives. The mirror still holds generation-7 entries, but the cloud
    // re-stamps every entry on each update, so no pre-update entry is
    // byte-equal to the new row. The accept stays queued until the echo
    // arrives as an own-row delta, then goes out from the echoed row with
    // the new generation entries.
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime_with_peer("accept-echoed-row", Some((peer, true)));
    let old_self = refreshed_self_candidates(7);
    assert_eq!(old_self.len(), 3);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_self_delta(&runtime, &shared, &mut state, &mut sink, old_self.clone()).await;
    let advertised = lan_candidate_set("192.168.1.70:7841");
    send_candidate_update(&mut sink, &mut state, &advertised)
        .await
        .unwrap();
    sink.sent.clear();
    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(
            peer,
            vec![registry_candidate(
                CandidateKind::Public,
                Some("203.0.113.9:7841"),
                3,
            )],
        ),
    )
    .await;
    assert!(
        sink.sent.is_empty(),
        "the offer must stay queued while the update is in flight"
    );
    assert!(state.pending_candidates.contains_key(&peer));
    assert_eq!(runtime.live_candidate_application_count(), 0);
    let mut expected_lan = registry_candidate(CandidateKind::Lan, Some("192.168.1.70:7841"), 8);
    expected_lan.provenance = CandidateProvenance::SelfReported;
    let echoed = vec![
        expected_lan.clone(),
        registry_candidate(CandidateKind::Relay, None, 8),
    ];
    deliver_self_delta(&runtime, &shared, &mut state, &mut sink, echoed.clone()).await;
    let accept = sent_connect_accept(&sink);
    assert_eq!(
        accept.candidates, echoed,
        "the queued offer must be answered from the echoed row, not the stale mirror"
    );
    assert!(
        accept
            .candidates
            .iter()
            .all(|candidate| candidate.generation.as_str() == "8"),
        "the accept must carry the new generation entries from the echo"
    );
    assert!(state.pending_candidates.is_empty());
    assert_eq!(runtime.live_candidate_application_count(), 1);
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test(start_paused = true)]
async fn connect_accept_echo_bound_sends_from_mirror() {
    // A lost echo must never stall accepts. With no own-row delta, the
    // bound clears the in-flight marker and the queued offer goes out
    // from the current mirror even if the echo is lost.
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime_with_peer("accept-echo-bound", Some((peer, true)));
    let old_self = refreshed_self_candidates(7);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_self_delta(&runtime, &shared, &mut state, &mut sink, old_self.clone()).await;
    let advertised = lan_candidate_set("192.168.1.70:7841");
    send_candidate_update(&mut sink, &mut state, &advertised)
        .await
        .unwrap();
    sink.sent.clear();
    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(
            peer,
            vec![registry_candidate(
                CandidateKind::Public,
                Some("203.0.113.9:7841"),
                3,
            )],
        ),
    )
    .await;
    assert!(sink.sent.is_empty());
    tokio::time::advance(SELF_ROW_ECHO_TIMEOUT + Duration::from_millis(10)).await;
    retry_pending_candidates(&mut sink, &shared, &runtime, &mut state)
        .await
        .unwrap();
    let accept = sent_connect_accept(&sink);
    assert_eq!(
        accept.candidates, old_self,
        "past the echo bound the queued offer falls back to the current mirror"
    );
    assert!(state.pending_candidates.is_empty());
    assert_eq!(runtime.live_candidate_application_count(), 1);
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn connect_accept_waits_for_the_last_candidate_update_echo() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime_with_peer("accept-last-echo", Some((peer, true)));
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    let mut advertised = lan_candidate_set("192.168.1.70:7841");
    send_candidate_update(&mut sink, &mut state, &advertised)
        .await
        .unwrap();
    advertised.public_candidates.push(PublicCandidate {
        addr: "203.0.113.70:7841".to_string(),
    });
    send_candidate_update(&mut sink, &mut state, &advertised)
        .await
        .unwrap();
    assert_eq!(wire_candidate_updates(&sink.sent).len(), 2);
    sink.sent.clear();

    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(peer, vec![]),
    )
    .await;
    assert!(
        sink.sent.is_empty(),
        "the offer must stay queued before any echo"
    );

    let mut first_echo = refreshed_self_candidates(8);
    first_echo.retain(|candidate| candidate.kind != CandidateKind::Public);
    deliver_self_delta(&runtime, &shared, &mut state, &mut sink, first_echo).await;
    assert!(
        sink.sent.is_empty(),
        "the first echo must not release the accept"
    );
    assert_eq!(runtime.live_candidate_application_count(), 0);

    let last_echo = refreshed_self_candidates(9);
    deliver_self_delta(&runtime, &shared, &mut state, &mut sink, last_echo.clone()).await;
    assert_eq!(sent_connect_accept(&sink).candidates, last_echo);
    assert_eq!(runtime.live_candidate_application_count(), 1);
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test(start_paused = true)]
async fn connect_accept_echo_bound_runs_from_the_last_candidate_update() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("accept-last-echo-bound", Some((peer, true)));
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    let advertised = lan_candidate_set("192.168.1.70:7841");
    send_candidate_update(&mut sink, &mut state, &advertised)
        .await
        .unwrap();
    let between_updates = SELF_ROW_ECHO_TIMEOUT / 2;
    tokio::time::advance(between_updates).await;
    send_candidate_update(&mut sink, &mut state, &advertised)
        .await
        .unwrap();
    sink.sent.clear();

    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(peer, vec![]),
    )
    .await;
    let first_echo = refreshed_self_candidates(8);
    deliver_self_delta(&runtime, &shared, &mut state, &mut sink, first_echo.clone()).await;

    tokio::time::advance(SELF_ROW_ECHO_TIMEOUT - between_updates).await;
    retry_pending_candidates(&mut sink, &shared, &runtime, &mut state)
        .await
        .unwrap();
    assert!(
        sink.sent.is_empty(),
        "the first update's deadline must not release the accept"
    );

    tokio::time::advance(between_updates).await;
    retry_pending_candidates(&mut sink, &shared, &runtime, &mut state)
        .await
        .unwrap();
    assert_eq!(
        sent_connect_accept(&sink).candidates,
        first_echo,
        "without the last echo, the accept falls back to the current mirror at the deadline"
    );
    assert_eq!(runtime.live_candidate_application_count(), 1);
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn pairing_window_expiring_now_drops_the_offer_again() {
    let (root, shared, runtime) = test_runtime("offer-window-expired");
    let peer = DeviceKeypair::generate().unwrap().public();
    runtime
        .apply_registry_row(&registry_row(peer, vec![]), 0)
        .await
        .unwrap();
    shared
        .store
        .rdv_upsert_pairing_window(&peer.to_hex(), unix_now_ms())
        .unwrap();
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(peer, vec![]),
    )
    .await;

    assert!(sink.sent.is_empty());
    assert_eq!(runtime.live_candidate_application_count(), 0);
    assert_eq!(shared.health.snapshot()["unverified_offers_dropped"], 1);
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

async fn deliver_tombstone(
    runtime: &Arc<RendezvousRuntime>,
    shared: &Arc<Shared>,
    account_key: &AccountSigningKeyPair,
    peer: PublicKey,
    sink: &mut RecordingSink,
) -> Result<(), ControlError> {
    let credential = RendezvousCredential {
        device_token: "unused-test-token".to_string(),
        account_signing_key: account_key.pin(),
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    let claims = DeviceTokenClaims {
        account_id: "account-test".to_string(),
        x25519_pubkey_hex: shared.keypair.public().to_hex(),
        token_id: "token-test".to_string(),
        token_version: "1".to_string(),
        expires_at_ms: DecimalString::new("4102444800000").unwrap(),
    };
    let config = fed_core::profile::RendezvousConfig {
        control_url: "wss://control.example/v1/ws".to_string(),
        relay_base_url: "wss://relay.example".to_string(),
        allow_insecure_relay: false,
        allow_insecure_enrollment: false,
    };
    let context = ControlSessionContext {
        shared,
        runtime,
        config: &config,
        credential: &credential,
        claims: &claims,
    };
    let message = signed_tombstone(account_key, peer);
    let mut state = SessionState::new();
    seed_cursor_before_first_frame(&mut state, &message);
    handle_server_message(
        sink,
        context,
        &mut state,
        &mut PendingRelayGrants::new(),
        message,
        &[],
    )
    .await
}

/// The next control session that a client opens. A connected computer also asks
/// for saved approvals over plain HTTP, and a service that has none says so.
async fn accept_control_session(listener: &TcpListener) -> std::io::Result<tokio::net::TcpStream> {
    const SESSION: &[u8] = b"GET /v1/ws ";
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut start = [0; SESSION.len()];
        if stream.peek(&mut start).await.is_ok() && start == SESSION {
            return Ok(stream);
        }
        let _ = tokio::io::AsyncWriteExt::write_all(
            &mut stream,
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
    }
}

#[allow(clippy::result_large_err)]
fn negotiate_rdv_subprotocol(
    _: &Request,
    mut response: Response,
) -> Result<Response, ErrorResponse> {
    response.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        RDV_SUBPROTOCOL
            .parse()
            .expect("valid websocket protocol header"),
    );
    Ok(response)
}

#[allow(clippy::result_large_err)]
fn negotiate_computer_rdv_subprotocol(
    request: &Request,
    response: Response,
) -> Result<Response, ErrorResponse> {
    assert_eq!(
        request.headers()["ck-rendezvous-accept"],
        "tombstone-self-v1"
    );
    assert_eq!(request.headers()[SEC_WEBSOCKET_PROTOCOL], RDV_SUBPROTOCOL);
    assert!(request.headers().contains_key("authorization"));
    negotiate_rdv_subprotocol(request, response)
}

fn control_test_config(
    root: &std::path::Path,
    shared: &Shared,
    account_key: &AccountSigningKeyPair,
    address: std::net::SocketAddr,
) -> fed_core::profile::RendezvousConfig {
    seed_control_test_credential(root, shared, account_key, "account-test");
    fed_core::profile::RendezvousConfig {
        control_url: format!("ws://{address}/v1/ws"),
        relay_base_url: "ws://relay.example".to_string(),
        allow_insecure_relay: true,
        allow_insecure_enrollment: false,
    }
}

fn seed_control_test_credential(
    root: &std::path::Path,
    shared: &Shared,
    account_key: &AccountSigningKeyPair,
    account_id: &str,
) -> RendezvousCredential {
    seed_control_test_credential_for_pin(root, shared, account_key.pin(), account_id)
}

fn seed_control_test_credential_for_pin(
    root: &std::path::Path,
    shared: &Shared,
    pin: AccountSigningKeyPin,
    account_id: &str,
) -> RendezvousCredential {
    let token_body = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "account_id": account_id,
            "x25519_pubkey_hex": shared.keypair.public().to_hex(),
            "token_id": "token-test",
            "token_version": "1",
            "expires_at_ms": "4102444800000",
        }))
        .unwrap(),
    );
    let device_token_path = root.join("device-token.json");
    let secrets = shared.secrets().unwrap();
    if secrets.credential_path().is_none() {
        secrets.initialize_credential(&device_token_path).unwrap();
    }
    let credential = RendezvousCredential {
        device_token: format!("{token_body}.test-signature"),
        account_signing_key: pin,
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    secrets.replace_for_test(credential.clone()).unwrap();
    credential
}

fn hello_challenge_frame() -> Message {
    let challenge = HelloChallenge {
        challenge_id: "01J4K9M3T2D0RZ1P1A9P7D6V5Q".to_string(),
        nonce: "55".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::new("4102444800000").unwrap(),
    };
    Message::Text(
        canonical_json(&ServerMessage::HelloChallenge(challenge))
            .unwrap()
            .into(),
    )
}

/// A data frame the session processes without ending: this session's
/// signed registry_snapshot barrier.
fn barrier_snapshot_frame(account_key: &AccountSigningKeyPair) -> Message {
    signed_barrier_frame(account_key, Vec::new())
}

fn signed_barrier_frame(account_key: &AccountSigningKeyPair, devices: Vec<RegistryRow>) -> Message {
    let payload = SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(1),
        devices,
    });
    server_message_frame(&ServerMessage::Signed(
        SignedEnvelope::sign(payload, account_key)
            .unwrap()
            .to_raw()
            .unwrap(),
    ))
}

fn registry_barrier_with_marker(
    account_key: &AccountSigningKeyPair,
    local: PublicKey,
) -> (PublicKey, Message) {
    // Put the marker below this computer in key order so a connect request
    // cannot be mistaken for a test's next candidate or heartbeat frame.
    let marker = PublicKey::from_hex(&format!("{}02", "00".repeat(31))).unwrap();
    assert!(marker < local);
    (
        marker,
        signed_barrier_frame(account_key, vec![registry_row(marker, Vec::new())]),
    )
}

async fn wait_for_registry_marker(shared: &Shared, marker: PublicKey) {
    let mut changes = shared.store.management_signals.subscribe_pairing();
    liveness_wait(
        async {
            while shared
                .store
                .rdv_registry_platform(marker)
                .unwrap()
                .is_none()
            {
                changes.changed().await.unwrap();
            }
        },
        "registry barrier must commit before advancing session timers",
    )
    .await;
}

async fn assert_control_frame_is_skipped(tag: &str, frame: Message) {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
    let (root, shared, runtime) = test_runtime(tag);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let config = control_test_config(&root, &shared, &account_key, listener.local_addr().unwrap());
    let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
    let data_frame = barrier_snapshot_frame(&account_key);
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_hdr_async(stream, negotiate_computer_rdv_subprotocol)
            .await
            .unwrap();
        let _ = ws.send(hello_challenge_frame()).await;
        for _ in 0..2 {
            let _ = timeout(std::time::Duration::from_secs(30), ws.next()).await;
        }
        // Ping has a reply to wait for; Pong does not. Keep the no-reply
        // observation short rather than exhausting the session's hang guard.
        let reply_wait = if matches!(&frame, Message::Ping(_)) {
            std::time::Duration::from_secs(30)
        } else {
            std::time::Duration::from_secs(1)
        };
        let _ = ws.send(frame).await;
        let _ = ws.send(data_frame).await;
        let _ = timeout(reply_wait, ws.next()).await;
        let _ = ws.send(Message::Close(None)).await;
    });
    let result = timeout(
        CONTROL_CONNECT_TIMEOUT * 2,
        run_control_session(
            Arc::clone(&shared),
            Arc::clone(&runtime),
            &config,
            &mut relay_requests,
            &mut candidate_updates,
        ),
    )
    .await
    .expect("control session should not hang after receiving a control frame");
    if let Err(error) = result {
        assert!(
            matches!(error, ControlError::Protocol(ref message) if message == "websocket closed"),
            "the server closed only after the barrier data frame: {error:?}"
        );
    }
    server.await.unwrap();
    assert_eq!(shared.health.snapshot()["rendezvous"], "unreachable");

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn ping_mid_session_is_skipped_and_next_data_frame_is_processed() {
    assert_control_frame_is_skipped("ping-control-frame", Message::Ping(vec![1].into())).await;
}

#[tokio::test]
async fn pong_mid_session_is_skipped_and_next_data_frame_is_processed() {
    assert_control_frame_is_skipped("pong-control-frame", Message::Pong(vec![1].into())).await;
}

async fn liveness_wait<T>(
    future: impl std::future::Future<Output = T>,
    message: &'static str,
) -> T {
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let watchdog =
        tokio::task::spawn_blocking(move || stop_rx.recv_timeout(Duration::from_secs(30)));
    tokio::pin!(future);
    tokio::select! {
        result = &mut future => { let _ = stop_tx.send(()); result },
        _ = watchdog => panic!("{message}"),
    }
}

async fn liveness_event(
    events: &mut tokio::sync::mpsc::UnboundedReceiver<LivenessEvent>,
    expected: LivenessEvent,
    message: &'static str,
) {
    liveness_wait(
        async {
            loop {
                match events.recv().await {
                    Some(event) if event == expected => return,
                    Some(_) => {}
                    None => panic!("{message}"),
                }
            }
        },
        message,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn missing_pong_exits_authenticated_session_with_staleness_error() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [26; 32]);
    let (root, shared, runtime) = test_runtime("pong-stale");
    let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn({
        let shared = Arc::clone(&shared);
        let runtime = Arc::clone(&runtime);
        async move {
            let mut socket = ScriptedControlSocket::silent().observe_liveness(events_tx);
            let result = run_liveness_session(&mut socket, &shared, &runtime, &account_key).await;
            (result, socket)
        }
    });

    liveness_event(
        &mut events_rx,
        LivenessEvent::Ready,
        "authenticated heartbeat loop never armed",
    )
    .await;
    tokio::time::advance(CONTROL_PING_INTERVAL).await;
    liveness_event(
        &mut events_rx,
        LivenessEvent::Ping,
        "authenticated session never sent its first Ping",
    )
    .await;
    tokio::time::advance(CONTROL_PONG_STALENESS).await;
    let (result, socket) = liveness_wait(
        task,
        "a missing Pong must end the authenticated session after its staleness window",
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(ControlError::ControlPongStale)));
    assert_eq!(
        socket
            .sent
            .iter()
            .filter(|message| matches!(message, Message::Ping(_)))
            .count(),
        1,
        "the stale session must have sent exactly one liveness Ping"
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn delayed_heartbeat_consumes_buffered_pong_before_stale_close() {
    let key = AccountSigningKeyPair::from_seed("account-test", [9; 32]);
    let (root, shared, runtime) = test_runtime("buffered-pong");
    for _ in 0..64 {
        let mut socket = ScriptedControlSocket::ponging(Duration::ZERO, 1);
        socket.ping_flush_delay = Some(CONTROL_PONG_STALENESS + Duration::from_secs(5));
        let result = run_liveness_session(&mut socket, &shared, &runtime, &key).await;
        assert!(
            result.is_ok(),
            "buffered Pong must be consumed before stale adjudication: {result:?}"
        );
        assert_eq!(
            socket.close_after_pongs,
            Some(0),
            "the buffered Pong was actually read"
        );
    }
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn pongs_across_several_heartbeat_intervals_keep_session_alive() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [27; 32]);
    let (root, shared, runtime) = test_runtime("pong-healthy");
    let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn({
        let shared = Arc::clone(&shared);
        let runtime = Arc::clone(&runtime);
        async move {
            let mut socket = ScriptedControlSocket::ponging(Duration::from_secs(5), 3)
                .observe_liveness(events_tx);
            let result = run_liveness_session(&mut socket, &shared, &runtime, &account_key).await;
            (result, socket)
        }
    });

    const MESSAGE: &str =
        "three promptly answered heartbeat intervals must not declare the socket stale";
    liveness_event(&mut events_rx, LivenessEvent::Ready, MESSAGE).await;
    for interval in 0..3 {
        tokio::time::advance(if interval == 0 {
            CONTROL_PING_INTERVAL
        } else {
            CONTROL_PING_INTERVAL - Duration::from_secs(5)
        })
        .await;
        liveness_event(&mut events_rx, LivenessEvent::Ping, MESSAGE).await;
        tokio::time::advance(Duration::from_secs(5)).await;
        liveness_event(&mut events_rx, LivenessEvent::Pong, MESSAGE).await;
    }
    let (result, socket) = liveness_wait(task, MESSAGE).await.unwrap();
    assert!(result.is_ok());
    assert_eq!(
        socket
            .sent
            .iter()
            .filter(|message| matches!(message, Message::Ping(_)))
            .count(),
        3
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn pong_within_staleness_window_keeps_session_alive() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [28; 32]);
    let (root, shared, runtime) = test_runtime("pong-late");
    let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn({
        let shared = Arc::clone(&shared);
        let runtime = Arc::clone(&runtime);
        async move {
            let mut socket =
                ScriptedControlSocket::ponging(CONTROL_PONG_STALENESS - Duration::from_secs(1), 2)
                    .observe_liveness(events_tx);
            let result = run_liveness_session(&mut socket, &shared, &runtime, &account_key).await;
            (result, socket)
        }
    });

    const MESSAGE: &str =
        "a second late-but-valid Pong must also avoid a false-positive staleness exit";
    liveness_event(&mut events_rx, LivenessEvent::Ready, MESSAGE).await;
    tokio::time::advance(CONTROL_PING_INTERVAL).await;
    liveness_event(&mut events_rx, LivenessEvent::Ping, MESSAGE).await;
    tokio::time::advance(CONTROL_PONG_STALENESS - Duration::from_secs(1)).await;
    liveness_event(&mut events_rx, LivenessEvent::Pong, MESSAGE).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(
        !task.is_finished(),
        "a Pong just inside the staleness window must keep the session alive"
    );
    tokio::time::advance(CONTROL_PING_INTERVAL - CONTROL_PONG_STALENESS).await;
    liveness_event(&mut events_rx, LivenessEvent::Ping, MESSAGE).await;
    tokio::time::advance(CONTROL_PONG_STALENESS - Duration::from_secs(1)).await;
    liveness_event(&mut events_rx, LivenessEvent::Pong, MESSAGE).await;
    let (result, _) = liveness_wait(task, MESSAGE).await.unwrap();
    assert!(result.is_ok());

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn stale_pong_reconnects_through_the_existing_control_client_loop() {
    use rusqlite::hooks::{AuthAction, Authorization};

    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [29; 32]);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let (root, shared, runtime) =
        test_runtime_with_control("pong-stale-reconnect", listener.local_addr().unwrap());
    let config = control_test_config(&root, &shared, &account_key, listener.local_addr().unwrap());
    let barrier = barrier_snapshot_frame(&account_key);
    // The registry can commit before the session finishes its first outbox
    // read. Hold that read so the test cannot rely on it happening quickly.
    let (outbox_started, outbox_started_rx) = tokio::sync::oneshot::channel();
    let (release_outbox, outbox_release_rx) = std::sync::mpsc::channel::<()>();
    shared
        .store
        .observe_sql_for_test({
            let mut outbox_started = Some(outbox_started);
            move |context| {
                let AuthAction::Read {
                    table_name: "rdv_ack_outbox",
                    ..
                } = context.action
                else {
                    return Authorization::Allow;
                };
                if let Some(started) = outbox_started.take() {
                    let _ = started.send(());
                    let _ = outbox_release_rx.recv();
                }
                Authorization::Allow
            }
        })
        .unwrap();
    let (session_loop_ready, session_loop_ready_rx) = tokio::sync::oneshot::channel();
    let (first_ping_seen, first_ping_seen_rx) = tokio::sync::oneshot::channel();
    let (first_closed, first_closed_rx) = tokio::sync::oneshot::channel();
    let (second_dial_seen, second_dial_seen_rx) = tokio::sync::oneshot::channel();
    let server_hold_cancel = CancellationToken::new();
    let server = tokio::spawn({
        let server_hold_cancel = server_hold_cancel.clone();
        async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut first = accept_hdr_async(stream, negotiate_rdv_subprotocol)
                .await
                .unwrap();
            first.send(hello_challenge_frame()).await.unwrap();
            for _ in 0..2 {
                first.next().await.unwrap().unwrap();
            }
            first.send(barrier).await.unwrap();
            let update = first.next().await.unwrap().unwrap();
            assert!(matches!(
                parse_client_message(update.to_text().unwrap().as_bytes()).unwrap(),
                ClientMessage::CandidateUpdate(_)
            ));
            session_loop_ready.send(()).unwrap();
            assert!(matches!(
                first.next().await.unwrap().unwrap(),
                Message::Ping(_)
            ));
            first_ping_seen.send(()).unwrap();

            // Read EOF directly from TCP. Polling the WebSocket again would
            // flush its automatic Pong and keep the client connected.
            let mut byte = [0];
            assert_eq!(
                tokio::io::AsyncReadExt::read(first.get_mut(), &mut byte)
                    .await
                    .unwrap(),
                0,
                "the client must close the first connection"
            );
            first_closed.send(()).unwrap();

            let second = accept_control_session(&listener).await.unwrap();
            second_dial_seen.send(()).unwrap();
            server_hold_cancel.cancelled().await;
            drop((first, second));
        }
    });
    let (_relay_handle, relay_requests) = crate::rdv_relay::relay_control_channel();
    let (candidate_sender, candidate_updates) = watch::channel(CandidateSet::empty());
    let control = spawn_control_client(
        Arc::clone(&shared),
        Arc::clone(&runtime),
        relay_requests,
        candidate_updates,
        Arc::new(crate::rdv_renew::production(
            shared.secrets().unwrap(),
            &config.control_url,
        )),
    )
    .expect("test profile configures control");

    liveness_wait(
        outbox_started_rx,
        "the first barrier must reach its outbox read",
    )
    .await
    .unwrap();
    // Request an advertisement while the outbox read is held. Seeing it on
    // the wire proves the client has returned to the already-armed select loop.
    candidate_sender.send(CandidateSet::empty()).unwrap();
    release_outbox.send(()).unwrap();
    liveness_wait(
        session_loop_ready_rx,
        "the client must leave the barrier handler",
    )
    .await
    .unwrap();
    // The watchdog prevents Tokio from auto-advancing while loopback I/O
    // completes. Only the two protocol intervals advance the simulated clock.
    liveness_wait(
        async {
            tokio::time::pause();
            tokio::time::advance(CONTROL_PING_INTERVAL).await;
            first_ping_seen_rx.await.unwrap();
            tokio::time::advance(CONTROL_PONG_STALENESS).await;
            first_closed_rx.await.unwrap();
            assert_eq!(
                shared.health.snapshot()["rendezvous"],
                "unreachable",
                "the missing Pong must end the first authenticated session before backoff"
            );
            tokio::time::resume();
        },
        "the heartbeat must send its first Ping and then close the silent connection",
    )
    .await;
    // Reconnect checks enrollment custody on the blocking pool before the
    // next generation begins. Advancing timers and yielding twice does not
    // guarantee that disk work has run. Resume real time and wait for the
    // server to accept the next dial, retaining both sockets until teardown.
    liveness_wait(
        second_dial_seen_rx,
        "the stale-Pong session must redial after backoff",
    )
    .await
    .unwrap();
    assert!(
        !control.is_finished(),
        "the stale-Pong error must not terminate the control client task"
    );
    assert_eq!(
        shared.roster.reconnect_generation(),
        2,
        "the stale session must begin a fresh reconnect generation"
    );

    shared.shutdown.cancel();
    server_hold_cancel.cancel();
    server.await.unwrap();
    control.abort();
    let _ = control.await;
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn first_challenge_read_times_out() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
    let (root, shared, runtime) = test_runtime("hello-timeout");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let config = control_test_config(&root, &shared, &account_key, listener.local_addr().unwrap());
    let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_hdr_async(stream, negotiate_rdv_subprotocol)
            .await
            .unwrap();
        let _ = timeout(CONTROL_CONNECT_TIMEOUT * 2, ws.next()).await;
    });

    // The challenge wait has its own, shorter budget than the upgrade.
    let error = timeout(
        CONTROL_CHALLENGE_TIMEOUT * 2,
        run_control_session(
            Arc::clone(&shared),
            Arc::clone(&runtime),
            &config,
            &mut relay_requests,
            &mut candidate_updates,
        ),
    )
    .await
    .expect("hello challenge read must be bounded")
    .unwrap_err();
    assert!(matches!(
        error,
        ControlError::Protocol(message) if message == "hello challenge timeout"
    ));
    server.await.unwrap();

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

async fn assert_queued_relay_open_refused(
    shared: &Arc<Shared>,
    runtime: &Arc<RendezvousRuntime>,
    peer: PublicKey,
) {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [19; 32]);
    let (credential, claims, config, challenge) =
        authenticated_session_inputs(shared, &account_key);
    let (relay, mut requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, mut candidates) = watch::channel(CandidateSet::empty());
    // Only hello and candidate_update may reach the sink.
    let (mut socket, third_write) = ScriptedControlSocket::blocked_after(2, Vec::new());
    let generation = runtime.begin_control_reconnect();
    let refusal = timeout(Duration::from_secs(30), async {
        tokio::select! {
            biased;
            _ = third_write => panic!("refused relay open reached the control sink"),
            outcome = relay.request_grant(peer) => outcome.unwrap_err(),
            result = test_authenticated_control_session(
                &mut socket, shared, runtime, &config, &credential, &claims,
                challenge, generation, &mut requests, &mut candidates,
            ) => panic!("control session ended without settling its waiter: {result:?}"),
        }
    })
    .await
    .expect("relay open waiter must settle");
    assert_eq!(refusal, RelayControlError::AdmissionRefused);
    assert_eq!(socket.sent.len(), 2);
}

#[tokio::test]
async fn queued_relay_open_refuses_a_tombstoned_peer() {
    let (root, shared, runtime) = test_runtime("queued-relay-tombstone");
    let peer = initiator_peers(shared.keypair.public(), 1)[0];
    shared
        .store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "retired-enrollment".into(),
            generation: DecimalString::from(1),
            supersession_generation: None,
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    assert_queued_relay_open_refused(&shared, &runtime, peer).await;
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn queued_relay_open_refuses_when_the_tombstone_lookup_fails() {
    let (root, shared, runtime) = test_runtime("queued-relay-lookup-error");
    let peer = initiator_peers(shared.keypair.public(), 1)[0];
    rusqlite::Connection::open(root.join("store.db"))
        .unwrap()
        .execute("DROP TABLE rdv_tombstone_summary", [])
        .unwrap();
    assert_queued_relay_open_refused(&shared, &runtime, peer).await;
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn queued_relay_open_refuses_when_the_local_key_sorts_higher() {
    let (root, shared, runtime) = test_runtime("queued-relay-key-order");
    let peer = std::iter::repeat_with(|| DeviceKeypair::generate().unwrap().public())
        .find(|peer| lower_pubkey_initiates(*peer, shared.keypair.public()))
        .unwrap();
    assert_queued_relay_open_refused(&shared, &runtime, peer).await;
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn stalled_control_write_reconnects_through_snapshot_and_applies_queued_tombstone() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [20; 32]);
    let identity = Arc::new(DeviceKeypair::generate().unwrap());
    let peer = initiator_peers(identity.public(), 1)[0];
    let authority_peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime_with_identity(
        "control-write-reconnect",
        Some((peer, true)),
        None,
        identity,
    );
    let authority_entry = shared
        .store
        .roster_commit(authority_peer, org_member(1, false))
        .unwrap();
    shared.roster.publish(authority_peer, authority_entry);
    assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));

    let queued_tombstone = server_message_frame(&signed_tombstone_at_seq(&account_key, peer, 2));
    let (mut stalled, write_blocked) =
        ScriptedControlSocket::blocked_after(2, vec![queued_tombstone]);
    let (relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
    let (credential, claims, config, challenge) =
        authenticated_session_inputs(&shared, &account_key);
    let first_generation = runtime.begin_control_reconnect();
    let (session_result, relay_result, blocked_result) =
        timeout(CONTROL_WRITE_TIMEOUT + Duration::from_secs(1), async {
            tokio::join!(
                test_authenticated_control_session(
                    &mut stalled,
                    &shared,
                    &runtime,
                    &config,
                    &credential,
                    &claims,
                    challenge,
                    first_generation,
                    &mut relay_requests,
                    &mut candidate_updates,
                ),
                relay_handle.request_grant(peer),
                write_blocked,
            )
        })
        .await
        .expect("a stalled relay-open write must return before the test bound");
    blocked_result.expect("the relay-open write never reached the pending sink");
    assert!(matches!(
        session_result,
        Err(ControlError::ControlWriteTimeout)
    ));
    assert!(matches!(relay_result, Err(RelayControlError::Disconnected)));
    assert_eq!(
        stalled.sent.len(),
        2,
        "hello and candidate update must finish"
    );
    assert_eq!(shared.health.snapshot()["rendezvous"], "unreachable");
    assert_eq!(runtime.tombstoned_for_test(peer), Some(false));
    assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));
    assert!(
        shared
            .store
            .roster_entry(authority_peer)
            .unwrap()
            .unwrap()
            .resync_required,
        "the first authenticated session must commit its reconnect barrier"
    );

    let stranded_tombstone = stalled
        .incoming
        .pop_front()
        .expect("the inbound tombstone must remain queued behind the stalled write");
    runtime
        .confirm_bundle_freshness(first_generation)
        .await
        .unwrap();
    assert!(
        !shared
            .store
            .roster_entry(authority_peer)
            .unwrap()
            .unwrap()
            .resync_required
    );

    let snapshot = ServerMessage::Signed(
        SignedEnvelope::sign(
            SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(1),
                devices: vec![registry_row(shared.keypair.public(), Vec::new())],
            }),
            &account_key,
        )
        .unwrap()
        .to_raw()
        .unwrap(),
    );
    let mut replay =
        ScriptedControlSocket::replay(vec![server_message_frame(&snapshot), stranded_tombstone]);
    let (_relay_handle, mut replay_relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
    let (credential, claims, config, challenge) =
        authenticated_session_inputs(&shared, &account_key);
    let replay_generation = runtime.begin_control_reconnect();
    timeout(
        CONTROL_WRITE_TIMEOUT + Duration::from_secs(1),
        test_authenticated_control_session(
            &mut replay,
            &shared,
            &runtime,
            &config,
            &credential,
            &claims,
            challenge,
            replay_generation,
            &mut replay_relay_requests,
            &mut candidate_updates,
        ),
    )
    .await
    .expect("the reconnect replay must finish")
    .expect("the reconnect replay must apply the snapshot and tombstone");

    assert!(
        shared
            .store
            .roster_entry(authority_peer)
            .unwrap()
            .unwrap()
            .resync_required,
        "the timeout-driven reconnect must commit a fresh authority barrier"
    );
    assert_eq!(runtime.tombstoned_for_test(peer), Some(true));
    assert_eq!(runtime.new_session_allowed_for_test(peer), Some(false));
    assert!(replay.sent.iter().any(|message| {
        message_bytes(message.clone())
            .ok()
            .and_then(|bytes| parse_client_message(&bytes).ok())
            .is_some_and(|message| matches!(message, ClientMessage::TombstoneAck(_)))
    }));

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn timed_out_control_write_clears_connected_health() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [21; 32]);
    let (root, shared, runtime) = test_runtime("control-write-health");
    let peer = initiator_peers(shared.keypair.public(), 1)[0];
    let (mut stalled, write_blocked) = ScriptedControlSocket::blocked_after(2, Vec::new());
    let (relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_candidate_sender, mut candidate_updates) = watch::channel(CandidateSet::empty());
    let (credential, claims, config, challenge) =
        authenticated_session_inputs(&shared, &account_key);
    let reconnect_generation = runtime.begin_control_reconnect();

    let (session_result, _relay_result, blocked_result) =
        timeout(CONTROL_WRITE_TIMEOUT + Duration::from_secs(1), async {
            tokio::join!(
                test_authenticated_control_session(
                    &mut stalled,
                    &shared,
                    &runtime,
                    &config,
                    &credential,
                    &claims,
                    challenge,
                    reconnect_generation,
                    &mut relay_requests,
                    &mut candidate_updates,
                ),
                relay_handle.request_grant(peer),
                write_blocked,
            )
        })
        .await
        .expect("a stalled control write must return before the test bound");
    blocked_result.expect("the control write never reached the pending sink");
    assert!(matches!(
        session_result,
        Err(ControlError::ControlWriteTimeout)
    ));
    assert_eq!(
        shared.health.snapshot()["rendezvous"],
        "unreachable",
        "health must be cleared before reconnect backoff"
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn slow_progressing_control_write_finishes_before_established_deadline() {
    let mut sink = SlowProgressSink::new();
    let started = Instant::now();
    write_control_message(
        &mut sink,
        Message::Text(r#"{"seq":"1","type":"candidate_update"}"#.into()),
    )
    .await
    .expect("a progressing 20-second write must not be treated as stalled");
    let elapsed = Instant::now().duration_since(started);
    assert_eq!(elapsed, Duration::from_secs(20));
    assert!(elapsed < CONTROL_WRITE_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn ack_drain_and_relay_open_share_the_control_write_deadline() {
    let (root, shared, _runtime) = test_runtime("control-write-paths");
    let joined = DeviceKeypair::generate().unwrap().public();
    shared
        .store
        .rdv_insert_join_notice("join-write-paths", joined, "tablet", "ios", "1000", "")
        .unwrap();
    shared
        .store
        .rdv_request_join_acks_for_fingerprint(&joined.fingerprint(), 2000)
        .unwrap();

    let mut ack_sink = ScriptedControlSocket::pending_writer();
    let mut ack_state = SessionState::new();
    let ack_error = timeout(
        CONTROL_WRITE_TIMEOUT + Duration::from_secs(1),
        drain_ack_outbox(&mut ack_sink, &shared, &mut ack_state),
    )
    .await
    .expect("ACK drain bypassed the shared control-write deadline")
    .unwrap_err();
    assert!(matches!(ack_error, ControlError::ControlWriteTimeout));

    let mut relay_sink = ScriptedControlSocket::pending_writer();
    let mut relay_state = SessionState::new();
    let mut pending_relay = PendingRelayGrants::new();
    let (response, receive_response) = tokio::sync::oneshot::channel();
    let relay_error = timeout(
        CONTROL_WRITE_TIMEOUT + Duration::from_secs(1),
        send_relay_open(
            &mut relay_sink,
            &mut relay_state,
            &mut pending_relay,
            RelayOpenRequest {
                peer: DeviceKeypair::generate().unwrap().public(),
                response,
            },
        ),
    )
    .await
    .expect("relay open bypassed the shared control-write deadline")
    .unwrap_err();
    assert!(matches!(relay_error, ControlError::ControlWriteTimeout));
    drop(receive_response);

    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn ack_outbox_is_retained_until_signed_receipt() {
    let (root, shared, _runtime) = test_runtime("ack-outbox");
    let device = DeviceKeypair::generate().unwrap().public();
    shared
        .store
        .rdv_insert_join_notice("join-test", device, "tablet", "ios", "1000", "")
        .unwrap();
    shared
        .store
        .rdv_request_join_acks_for_fingerprint(&device.fingerprint(), 2000)
        .unwrap();
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    drain_ack_outbox(&mut sink, &shared, &mut state)
        .await
        .unwrap();
    assert_eq!(sink.sent.len(), 1);
    assert_eq!(shared.store.rdv_ack_outbox().unwrap().len(), 1);
    handle_join_receipt(
        &shared,
        &DeviceJoinedReceipt {
            server_seq: DecimalString::from(1),
            join_event_id: "join-test".to_string(),
        },
    )
    .await
    .unwrap();
    assert!(shared.store.rdv_ack_outbox().unwrap().is_empty());
    // Find the notice by its join_event_id rather than by position. The
    // query behind this has no ORDER BY -- the set genuinely is unordered, so
    // adding one to production would be cargo-culting -- and indexing [0]
    // passes only because SQLite happens to scan in rowid order, which it
    // never promised. Identity is what this assertion means.
    assert!(
        shared
            .store
            .rdv_join_notices()
            .unwrap()
            .iter()
            .any(|notice| notice.join_event_id == "join-test" && notice.acked_at_ms.is_some()),
        "the notice for this join event must be acked"
    );
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn device_joined_receipt_survives_wire_parse_and_acks() {
    let (root, shared, runtime) = test_runtime("ack-outbox-wire");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [18; 32]);
    let device = DeviceKeypair::generate().unwrap().public();
    shared
        .store
        .rdv_insert_join_notice("join-wire-test", device, "tablet", "ios", "1000", "")
        .unwrap();
    shared
        .store
        .rdv_request_join_acks_for_fingerprint(&device.fingerprint(), 2000)
        .unwrap();

    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::json!({
            "type": "registry_snapshot",
            "server_seq": "1",
            "devices": []
        }),
    )
    .await
    .unwrap();
    assert_eq!(state.server_cursor.expected_next, Some(2));
    assert_eq!(sink.sent.len(), 1, "snapshot must drain the ACK outbox");

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::json!({
            "type": "device_joined_receipt",
            "server_seq": "2",
            "join_event_id": "join-wire-test"
        }),
    )
    .await
    .unwrap();

    assert_eq!(state.server_cursor.expected_next, Some(3));
    assert!(shared.store.rdv_ack_outbox().unwrap().is_empty());
    // By identity, not position -- see the note on the sibling test above.
    assert!(
        shared
            .store
            .rdv_join_notices()
            .unwrap()
            .iter()
            .any(|notice| notice.join_event_id == "join-wire-test" && notice.acked_at_ms.is_some()),
        "the notice for this join event must be acked"
    );
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn historical_device_joined_preserves_snapshot_candidates_and_receipt_time() {
    let (root, shared, runtime) = test_runtime("joined-notice-only");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [10; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();
    let current_candidates = vec![
        registry_candidate(CandidateKind::Public, Some("203.0.113.9:7841"), 2),
        registry_candidate(CandidateKind::Relay, None, 2),
    ];
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, current_candidates.clone())],
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let before = shared.store.rdv_candidates_with_timing(peer).unwrap();
    assert!(before.iter().any(|(candidate, _)| {
        candidate.generation == DecimalString::from(2)
            && candidate.addr.as_deref() == Some("203.0.113.9:7841")
    }));

    let mut joined_payload = serde_json::to_value(SignedPayload::DeviceJoined(DeviceJoined {
        server_seq: DecimalString::from(2),
        device: registry_row(
            peer,
            vec![registry_candidate(CandidateKind::Relay, None, 1)],
        ),
        issued_at_ms: DecimalString::new("4102444700000").unwrap(),
        join_event_id: "join-event-test".to_string(),
    }))
    .unwrap();
    joined_payload.as_object_mut().unwrap().insert(
        "join_event_id".to_string(),
        Value::String("join-event-test".to_string()),
    );
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        joined_payload,
    )
    .await
    .unwrap();

    let notices = shared.store.rdv_join_notices().unwrap();
    assert!(notices.iter().any(|notice| {
        notice.join_event_id == "join-event-test" && notice.device_pubkey == peer.to_hex()
    }));
    assert_eq!(
        shared.store.rdv_candidates_with_timing(peer).unwrap(),
        before,
        "historical join evidence must not replace candidates or refresh receipt times"
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn failed_authoritative_snapshot_forces_reconnect_and_fresh_barrier_replay() {
    let (root, shared, runtime) = test_runtime("failed-snapshot-replay");
    let generation = runtime.begin_control_reconnect();
    shared.roster.removal_other_connection_status(true);
    shared
        .roster
        .note_removal_other_snapshot(generation, "account-binding");
    assert!(shared.roster.removal_other_snapshot().is_some());
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [13; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();
    let payload = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
        server_seq: DecimalString::from(1),
        devices: vec![registry_row(peer, Vec::new())],
    }))
    .unwrap();
    shared
        .store
        .fault_hooks()
        .arm(FaultPoint::RdvApplyAuthoritativeSnapshot);

    let mut failed_state = SessionState::new();
    let error = deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut failed_state,
        &mut RecordingSink::default(),
        payload.clone(),
    )
    .await
    .expect_err("a failed authoritative snapshot must terminate the control session");
    assert!(matches!(error, ControlError::RegistrySnapshotNotDurable));
    assert!(shared.roster.removal_other_snapshot().is_none());
    assert_eq!(
        failed_state.server_cursor.expected_next,
        Some(2),
        "the old session consumed the barrier before persistence failed"
    );
    assert_eq!(runtime.peer_count(), 0, "failed rows must not be published");

    // Each control reconnect constructs a fresh SessionState, so the replayed
    // snapshot is a new barrier rather than a duplicate of the failed one.
    let mut replay_state = SessionState::new();
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut replay_state,
        &mut RecordingSink::default(),
        payload,
    )
    .await
    .expect("the fresh control session must apply the replayed snapshot");
    assert_eq!(replay_state.server_cursor.expected_next, Some(2));
    assert_eq!(runtime.peer_count(), 1, "replayed rows must be published");

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn failed_authoritative_delta_forces_reconnect_and_snapshot_replay() {
    let (root, shared, runtime) = test_runtime("failed-delta-replay");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [14; 32]);
    let peer = loop {
        let candidate = DeviceKeypair::generate().unwrap().public();
        if lower_pubkey_initiates(shared.keypair.public(), candidate) {
            break candidate;
        }
    };
    let candidates = vec![registry_candidate(
        CandidateKind::Public,
        Some("203.0.113.12:7841"),
        1,
    )];
    let row = registry_row(peer, candidates.clone());
    let mut failed_state = SessionState::new();
    let mut failed_sink = RecordingSink::default();
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut failed_state,
        &mut failed_sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: Vec::new(),
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    shared
        .store
        .fault_hooks()
        .arm(FaultPoint::RdvApplyAuthoritativeRow);

    let generation = runtime.begin_control_reconnect();
    shared.roster.removal_other_connection_status(true);
    shared
        .roster
        .note_removal_other_snapshot(generation, "account-binding");
    assert!(shared.roster.removal_other_snapshot().is_some());
    let error = deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut failed_state,
        &mut failed_sink,
        serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(2),
            device: row.clone(),
            change: RegistryChange::Updated,
        }))
        .unwrap(),
    )
    .await
    .expect_err("a failed authoritative delta must terminate the control session");
    assert!(matches!(error, ControlError::RegistryDeltaNotDurable));
    assert!(shared.roster.removal_other_snapshot().is_none());
    assert_eq!(failed_state.server_cursor.expected_next, Some(3));
    assert_eq!(
        runtime.peer_count(),
        0,
        "an uncommitted row must not publish"
    );
    assert!(
        shared.store.rdv_candidates(peer).unwrap().is_empty(),
        "an uncommitted row must not replace durable candidates"
    );
    assert!(
        shared.store.rdv_supersession_for(peer).unwrap().is_none(),
        "an uncommitted row must not advance the supersession watermark"
    );
    assert!(
        failed_sink.sent.is_empty() && failed_state.unasked_peers.is_empty(),
        "an uncommitted row must not get as far as asking for addresses"
    );

    let mut replay_state = SessionState::new();
    let mut replay_sink = RecordingSink::default();
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut replay_state,
        &mut replay_sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![row.clone()],
        }))
        .unwrap(),
    )
    .await
    .expect("a fresh control session must apply the replayed row");
    assert_eq!(runtime.peer_count(), 1);
    assert_eq!(shared.store.rdv_candidates(peer).unwrap(), candidates);
    assert_eq!(
        shared
            .store
            .rdv_supersession_for(peer)
            .unwrap()
            .unwrap()
            .superseded_through_generation,
        2
    );
    assert_eq!(replay_state.server_cursor.expected_next, Some(2));
    assert!(replay_sink.sent.is_empty());
    assert_eq!(
        replay_state.unasked_peers,
        HashSet::from([peer]),
        "the replayed row is handled to the end; its device isn't paired, so it isn't asked"
    );

    // The host can also receive a row without the wire parser. An invalid
    // supersession generation can be skipped, but the old list is no longer usable.
    let generation = runtime.begin_control_reconnect();
    shared.roster.removal_other_connection_status(true);
    shared
        .roster
        .note_removal_other_snapshot(generation, "account-binding");
    assert!(shared.roster.removal_other_snapshot().is_some());
    let mut skipped = row;
    skipped.supersession_generation = Some(DecimalString::new("18446744073709551616").unwrap());
    runtime
        .apply_registry_row_bound(&skipped, 2, None, Some(RegistryChange::Updated))
        .await
        .unwrap();
    assert!(shared.roster.removal_other_snapshot().is_none());

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn snapshot_candidate_wake_observes_the_committed_bulk_state() {
    let (root, shared, runtime) = test_runtime("snapshot-wake-after-commit");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [12; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();
    // Both endpoints must pass the public-candidate filter for this to be a
    // dial-plan change. Documentation addresses never wake a peer.
    let old = registry_candidate(CandidateKind::Public, Some("8.8.8.20:7841"), 1);
    let newest = registry_candidate(CandidateKind::Public, Some("8.8.8.21:7841"), 2);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, vec![old])],
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(runtime.peer_count(), 1);

    let wake_checked = Arc::new(AtomicBool::new(false));
    runtime.set_before_candidate_refresh_hook({
        let store = Arc::clone(&shared.store);
        let newest = newest.clone();
        let wake_checked = Arc::clone(&wake_checked);
        move || {
            assert_eq!(
                store.rdv_candidates(peer).unwrap(),
                vec![newest],
                "CandidatesRefreshed must not precede the snapshot commit"
            );
            wake_checked.store(true, Ordering::SeqCst);
        }
    });

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(2),
            devices: vec![registry_row(peer, vec![newest])],
        }))
        .unwrap(),
    )
    .await
    .unwrap();

    assert!(wake_checked.load(Ordering::SeqCst));
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn removed_delta_withdraws_candidates_and_platform_but_empty_update_does_not() {
    let (root, shared, runtime) = test_runtime("delta-withdrawal");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [12; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();
    let initial = registry_candidate(CandidateKind::Public, Some("203.0.113.20:7841"), 1);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, vec![initial.clone()])],
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let original_platform = shared.store.rdv_registry_platform(peer).unwrap();
    assert!(original_platform.is_some());
    let listed = runtime.peer_count();
    // The third change is for a device that has no task any more.
    for (seq, change) in [
        (2, RegistryChange::Updated),
        (3, RegistryChange::Removed),
        (4, RegistryChange::Removed),
    ] {
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(seq),
                device: registry_row(peer, vec![]),
                change,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        if seq == 2 {
            assert_eq!(
                shared.store.rdv_candidates(peer).unwrap(),
                vec![initial.clone()]
            );
            assert_eq!(
                shared.store.rdv_registry_platform(peer).unwrap(),
                original_platform
            );
        } else {
            assert!(
                shared.store.rdv_candidates(peer).unwrap().is_empty(),
                "Removed delta must durably withdraw candidates"
            );
            assert!(
                shared.store.rdv_registry_platform(peer).unwrap().is_none(),
                "Removed delta must durably withdraw an unrostered peer's platform hint"
            );
            assert_eq!(
                runtime.peer_count(),
                listed - 1,
                "a removed device has no task"
            );
        }
    }
    let replacement = registry_candidate(CandidateKind::Public, Some("203.0.113.21:7841"), 2);
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(5),
            device: registry_row(peer, vec![replacement.clone()]),
            change: RegistryChange::Added,
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(runtime.peer_count(), listed);
    assert_eq!(
        shared.store.rdv_candidates(peer).unwrap(),
        vec![replacement]
    );
    assert_eq!(
        shared.store.rdv_registry_platform(peer).unwrap(),
        original_platform
    );
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn updated_registry_delta_discovers_an_unknown_peer() {
    let (root, shared, runtime) = test_runtime("updated-delta-discovery");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [11; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: Vec::new(),
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(runtime.peer_count(), 0);

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(2),
            device: registry_row(
                peer,
                vec![registry_candidate(
                    CandidateKind::Public,
                    Some("203.0.113.10:7841"),
                    1,
                )],
            ),
            change: RegistryChange::Updated,
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(runtime.peer_count(), 1);

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// The service allows ten requests a minute for each device. A computer that
/// asked every device of a large account left nothing for the ones it needs.
#[tokio::test(start_paused = true)]
async fn only_paired_devices_are_asked_for_their_addresses() {
    let (root, shared, runtime) = test_runtime("connect-request-paired-only");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [27; 32]);
    let local = shared.keypair.public();
    let peers = initiator_peers(local, 3);
    let [paired, paired_later, unpaired] = peers[..] else {
        unreachable!()
    };
    pair_devices(&shared, &runtime, &[paired]);
    let host = CallosumControl::new(&shared, &runtime);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    let asked = |sink: &RecordingSink| {
        sent_connect_requests(sink)
            .into_iter()
            .map(|request| request.to)
            .collect::<Vec<_>>()
    };

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: peers
                .iter()
                .map(|peer| registry_row(*peer, Vec::new()))
                .collect(),
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(asked(&sink), [paired.to_hex()]);
    assert_eq!(state.unasked_peers, HashSet::from([paired_later, unpaired]));

    // The heartbeat of the control session looks again.
    pair_devices(&shared, &runtime, &[paired_later]);
    state.ask_newly_paired(|peer| host.asks_for_candidates(peer));
    send_next_connect_retry(&mut sink, local, &mut state)
        .await
        .unwrap();
    assert_eq!(asked(&sink), [paired.to_hex(), paired_later.to_hex()]);
    assert_eq!(state.unasked_peers, HashSet::from([unpaired]));

    // A device that is unpaired while its retry waits isn't asked again.
    state.clear_requested_peer(paired);
    state.enqueue_connect_retry(paired, Instant::now(), false);
    state.set_unpaired_retries_aside(|peer| peer != paired);
    assert!(state.connect_retries.is_empty() && state.retry_not_before.is_none());
    assert_eq!(state.unasked_peers, HashSet::from([paired, unpaired]));

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn rate_limited_eleventh_connect_request_retries_with_fresh_identity_after_pace() {
    let (root, shared, runtime) = test_runtime("connect-retry-eleventh");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [21; 32]);
    let local = shared.keypair.public();
    let peers = initiator_peers(local, 11);
    pair_devices(&shared, &runtime, &peers);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: peers
                .iter()
                .map(|peer| registry_row(*peer, Vec::new()))
                .collect(),
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let initial = sent_connect_requests(&sink);
    assert_eq!(
        initial.len(),
        11,
        "the snapshot must exercise the 11-into-10 burst"
    );
    let mut fake_server = FakeConnectServer::with_source_tokens(10);
    for request in &initial[..10] {
        fake_server.handle_request(local, request, 2).unwrap();
    }
    let refused = initial.last().unwrap().clone();
    let refused_seq = refused.seq.parse_u64().unwrap();
    let refused_peer = PublicKey::from_hex(&refused.to).unwrap();
    let refusal = fake_server
        .handle_request(local, &refused, 2)
        .expect_err("the eleventh request must exhaust the 10-token source bucket");

    deliver_server_message(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        ServerMessage::Refusal(*refusal),
    )
    .await
    .unwrap();
    assert!(!state.requested.contains_key(&refused_peer));
    assert!(!state.inflight_seq.contains_key(&refused_seq));
    assert_eq!(
        state.connect_retries.iter().copied().collect::<Vec<_>>(),
        vec![refused_peer]
    );
    assert!(state.connect_retry_set.contains(&refused_peer));

    let deadline = state.retry_not_before.unwrap();
    let retry_task = tokio::spawn(async move {
        sleep_until(deadline).await;
        send_next_connect_retry(&mut sink, local, &mut state)
            .await
            .unwrap();
        (state, sink)
    });
    tokio::task::yield_now().await;
    assert!(
        !retry_task.is_finished(),
        "a refusal must not retry immediately"
    );
    tokio::time::advance(Duration::from_millis(5_999)).await;
    tokio::task::yield_now().await;
    assert!(
        !retry_task.is_finished(),
        "the 6-second server delay is authoritative"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let (state, sink) = retry_task.await.unwrap();

    let after_retry = sent_connect_requests(&sink);
    assert_eq!(after_retry.len(), 12, "one paced retry must be emitted");
    let retry = after_retry.last().unwrap();
    assert_eq!(retry.to, refused.to);
    assert!(retry.seq.parse_u64().unwrap() > refused_seq);
    assert_ne!(retry.offer_nonce, refused.offer_nonce);
    assert_eq!(
        state.requested[&refused_peer].seq,
        retry.seq.parse_u64().unwrap()
    );
    assert_eq!(
        state.inflight_seq[&retry.seq.parse_u64().unwrap()],
        refused_peer
    );
    assert!(state.connect_retries.is_empty());

    fake_server.source_tokens = 1;
    fake_server.handle_request(local, retry, 3).unwrap();
    let offered = fake_server.offers.get(&refused_peer).unwrap();
    assert_eq!(offered.from, local.to_hex());
    assert_eq!(offered.offer_nonce, retry.offer_nonce);

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn rate_limited_connect_retry_batch_drains_fifo_without_rebursting() {
    let (root, shared, runtime) = test_runtime("connect-retry-batch");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [22; 32]);
    let local = shared.keypair.public();
    let peers = initiator_peers(local, 5);
    pair_devices(&shared, &runtime, &peers);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: peers
                .iter()
                .map(|peer| registry_row(*peer, Vec::new()))
                .collect(),
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let initial = sent_connect_requests(&sink);
    assert_eq!(initial.len(), peers.len());
    for (index, request) in initial.iter().enumerate() {
        deliver_server_message(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            ServerMessage::Refusal(rate_limited_connect_refusal(
                index as u64 + 2,
                request.seq.parse_u64().unwrap(),
                6_000,
            )),
        )
        .await
        .unwrap();
    }
    assert_eq!(state.connect_retries.len(), peers.len());

    let mut retry_times = Vec::new();
    for (index, expected_peer) in peers.iter().enumerate() {
        let deadline = state.retry_not_before.unwrap();
        tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
        let sent_before = sent_connect_requests(&sink).len();
        let queued_before = state.connect_retries.len();
        send_next_connect_retry(&mut sink, local, &mut state)
            .await
            .unwrap();
        retry_times.push(Instant::now());
        assert_eq!(sent_connect_requests(&sink).len(), sent_before + 1);
        assert_eq!(state.connect_retries.len(), queued_before - 1);
        assert_eq!(
            PublicKey::from_hex(&sent_connect_requests(&sink).last().unwrap().to).unwrap(),
            *expected_peer,
            "FIFO retry order must break deterministic tail starvation"
        );
        if index + 1 < peers.len() {
            assert!(state.retry_not_before.is_some());
        }
    }
    assert!(state.connect_retries.is_empty());
    assert!(state.connect_retry_set.is_empty());
    assert!(state.retry_not_before.is_none());
    for times in retry_times.windows(2) {
        assert!(
            times[1].duration_since(times[0]) >= CONNECT_RETRY_PACE,
            "queued retries must never flush in one burst"
        );
    }

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn queued_retry_blocks_registry_resend_and_revalidates_before_send() {
    let (root, shared, runtime) = test_runtime("connect-retry-revalidation");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [24; 32]);
    let local = shared.keypair.public();
    let peer = initiator_peers(local, 1)[0];
    pair_devices(&shared, &runtime, &[peer]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, Vec::new())],
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let refused_seq = sent_connect_requests(&sink)[0].seq.parse_u64().unwrap();
    deliver_server_message(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        ServerMessage::Refusal(rate_limited_connect_refusal(2, refused_seq, 6_000)),
    )
    .await
    .unwrap();

    let mut offline_row = registry_row(peer, Vec::new());
    offline_row.online = false;
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(3),
            device: offline_row,
            change: RegistryChange::Offline,
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(sent_connect_requests(&sink).len(), 1);
    assert!(state.connect_retry_set.contains(&peer));

    let deadline = state.retry_not_before.unwrap();
    tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
    send_next_connect_retry(&mut sink, local, &mut state)
        .await
        .unwrap();
    assert_eq!(sent_connect_requests(&sink).len(), 2);
    assert_eq!(
        sent_connect_requests(&sink).last().unwrap().to,
        peer.to_hex()
    );

    let non_initiator = loop {
        let candidate = DeviceKeypair::generate().unwrap().public();
        if !lower_pubkey_initiates(local, candidate) && candidate != local {
            break candidate;
        }
    };
    state.authoritative_peers.insert(non_initiator);
    state.enqueue_connect_retry(non_initiator, Instant::now(), false);
    let deadline = state.retry_not_before.unwrap();
    tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
    let sent_before = sent_connect_requests(&sink).len();
    send_next_connect_retry(&mut sink, local, &mut state)
        .await
        .unwrap();
    assert_eq!(sent_connect_requests(&sink).len(), sent_before);
    assert!(!state.connect_retry_set.contains(&non_initiator));

    let removed_peer = initiator_peers(local, 1)[0];
    state.authoritative_peers.insert(removed_peer);
    state.enqueue_connect_retry(removed_peer, Instant::now(), false);
    state.authoritative_peers.remove(&removed_peer);
    send_next_connect_retry(&mut sink, local, &mut state)
        .await
        .unwrap();
    assert_eq!(sent_connect_requests(&sink).len(), sent_before);
    assert!(!state.connect_retry_set.contains(&removed_peer));

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn stale_connect_refusal_cannot_clear_a_newer_request_for_the_peer() {
    let (root, shared, runtime) = test_runtime("connect-retry-stale-refusal");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [23; 32]);
    let peer = initiator_peers(shared.keypair.public(), 1)[0];
    pair_devices(&shared, &runtime, &[peer]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, Vec::new())],
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let old_seq = state.requested[&peer].seq;
    assert_eq!(state.clear_requested_seq(old_seq), Some(peer));
    let newer_seq = old_seq + 1;
    state.seq = newer_seq;
    state.record_connect_request(peer, newer_seq, mint_offer_nonce());

    deliver_server_message(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        ServerMessage::Refusal(rate_limited_connect_refusal(2, old_seq, 6_000)),
    )
    .await
    .unwrap();
    assert_eq!(state.requested[&peer].seq, newer_seq);
    assert_eq!(state.inflight_seq.get(&newer_seq), Some(&peer));
    assert!(!state.inflight_seq.contains_key(&old_seq));
    assert!(state.connect_retries.is_empty());

    state.requested.get_mut(&peer).unwrap().sent_at = Instant::now() - REQUEST_RETRY_TTL;
    state.expire_requested_into_retries(shared.keypair.public());
    assert!(!state.requested.contains_key(&peer));
    assert!(!state.inflight_seq.contains_key(&newer_seq));
    assert_eq!(
        state.connect_retries.iter().copied().collect::<Vec<_>>(),
        vec![peer]
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// Whether the production half of `source` (everything before its first
/// `#[cfg(test)]`) calls `expire_requested_into_retries`, which turns an
/// expired relay request into a retry, and whether it still calls
/// `prune_requested`, which silently dropped it instead and must stay gone.
fn requested_expiry_wiring(source: &str) -> (bool, bool) {
    let production = source.split("#[cfg(test)]").next().unwrap();
    (
        production.contains("state.expire_requested_into_retries(local_pubkey);"),
        production.contains("state.prune_requested();"),
    )
}

#[test]
fn requested_expiry_driver_is_wired_into_the_control_select() {
    // Self-test before scanning the real file, so a blind check fails here
    // instead of passing: a `prune_requested()` call in production code
    // must be detected, and the same call in test-only code ignored.
    let planted = "fn select() {\n    state.expire_requested_into_retries(local_pubkey);\n    state.prune_requested();\n}\n";
    assert_eq!(requested_expiry_wiring(planted), (true, true));
    let test_only = "fn select() {\n    state.expire_requested_into_retries(local_pubkey);\n}\n#[cfg(test)]\nfn t() { state.prune_requested(); }\n";
    assert_eq!(requested_expiry_wiring(test_only), (true, false));

    assert_eq!(
        requested_expiry_wiring(include_str!("../../../fed-client/src/control/engine.rs")),
        (true, false)
    );
}

#[tokio::test(start_paused = true)]
async fn silent_offer_expiry_retries_once_and_accept_clears_connect_state() {
    let (root, shared, runtime) = test_runtime("connect-retry-silent-expiry");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [25; 32]);
    let local = shared.keypair.public();
    let peer = initiator_peers(local, 1)[0];
    pair_devices(&shared, &runtime, &[peer]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![registry_row(peer, Vec::new())],
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let initial = sent_connect_requests(&sink);
    assert_eq!(initial.len(), 1);
    let initial_request = initial[0].clone();
    let initial_seq = initial_request.seq.parse_u64().unwrap();
    assert_eq!(state.requested[&peer].seq, initial_seq);

    let mut fake_server = FakeConnectServer::with_source_tokens(1);
    fake_server
        .handle_request(local, &initial_request, 2)
        .unwrap();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(
        fake_server.offers.remove(&peer).is_some(),
        "the server offer must die silently after its 30-second TTL"
    );

    tokio::time::advance(Duration::from_secs(24)).await;
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(2),
            device: registry_row(peer, Vec::new()),
            change: RegistryChange::Updated,
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(sent_connect_requests(&sink).len(), 1);
    assert_eq!(state.requested[&peer].seq, initial_seq);

    tokio::time::advance(Duration::from_secs(5)).await;
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(3),
            device: registry_row(peer, Vec::new()),
            change: RegistryChange::Updated,
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        sent_connect_requests(&sink).len(),
        1,
        "a post-TTL registry row must not bypass the paced retry queue"
    );
    assert_eq!(state.requested[&peer].seq, initial_seq);

    state.last_retry_sent_at = Some(Instant::now());
    assert_eq!(state.earliest_requested_deadline(), Some(Instant::now()));
    state.expire_requested_into_retries(local);
    assert!(!state.requested.contains_key(&peer));
    assert!(!state.inflight_seq.contains_key(&initial_seq));
    assert_eq!(
        state.connect_retries.iter().copied().collect::<Vec<_>>(),
        vec![peer]
    );
    assert!(state.connect_retry_set.contains(&peer));

    let deadline = state.retry_not_before.unwrap();
    let retry_task = tokio::spawn(async move {
        sleep_until(deadline).await;
        send_next_connect_retry(&mut sink, local, &mut state)
            .await
            .unwrap();
        (state, sink)
    });
    tokio::time::advance(CONNECT_RETRY_PACE - Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert!(
        !retry_task.is_finished(),
        "silent-expiry retries must use the existing six-second pace"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let (mut state, mut sink) = retry_task.await.unwrap();

    let requests = sent_connect_requests(&sink);
    assert_eq!(requests.len(), 2);
    let retry = requests.last().unwrap().clone();
    let retry_seq = retry.seq.parse_u64().unwrap();
    assert!(retry_seq > initial_seq);
    assert_ne!(retry.offer_nonce, initial_request.offer_nonce);
    assert_eq!(state.requested[&peer].seq, retry_seq);
    assert!(state.connect_retries.is_empty());

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::ConnectAccepted(ConnectAccepted {
            server_seq: DecimalString::from(4),
            from: peer.to_hex(),
            candidates: Vec::new(),
            offer_nonce: retry.offer_nonce,
            issued_at_ms: DecimalString::from(1_000),
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(!state.requested.contains_key(&peer));
    assert!(!state.inflight_seq.contains_key(&retry_seq));
    assert!(!state.connect_retry_set.contains(&peer));
    assert!(state.connect_retries.is_empty());
    assert!(!state.connect_retry_due.contains_key(&peer));

    tokio::time::advance(REQUEST_RETRY_TTL).await;
    state.expire_requested_into_retries(local);
    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(5),
            device: registry_row(local, Vec::new()),
            change: RegistryChange::Updated,
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        sent_connect_requests(&sink).len(),
        2,
        "a completed candidate exchange must not be re-driven by TTL expiry"
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn refusal_and_requested_ttl_expiry_commute_without_rebursting() {
    let (root, shared, runtime) = test_runtime("connect-retry-expiry-commute");
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [26; 32]);
    let local = shared.keypair.public();
    let peers = initiator_peers(local, 3);
    pair_devices(&shared, &runtime, &peers);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    deliver_signed_value(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: peers
                .iter()
                .map(|peer| registry_row(*peer, Vec::new()))
                .collect(),
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let initial = sent_connect_requests(&sink);
    assert_eq!(initial.len(), peers.len());
    let initial_by_peer = initial
        .iter()
        .map(|request| {
            (
                PublicKey::from_hex(&request.to).unwrap(),
                request.seq.parse_u64().unwrap(),
            )
        })
        .collect::<HashMap<_, _>>();

    let refusal_first = peers[0];
    deliver_server_message(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        ServerMessage::Refusal(rate_limited_connect_refusal(
            2,
            initial_by_peer[&refusal_first],
            6_000,
        )),
    )
    .await
    .unwrap();
    assert_eq!(state.connect_retries.len(), 1);

    tokio::time::advance(REQUEST_RETRY_TTL).await;
    state.expire_requested_into_retries(local);
    let expiry_first = peers[1];
    assert!(!state.requested.contains_key(&expiry_first));
    assert!(!state.requested.contains_key(&peers[2]));
    assert_eq!(state.connect_retries.len(), 3);
    assert_eq!(state.connect_retry_set.len(), 3);

    deliver_server_message(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        ServerMessage::Refusal(rate_limited_connect_refusal(
            3,
            initial_by_peer[&expiry_first],
            6_000,
        )),
    )
    .await
    .unwrap();
    state.expire_requested_into_retries(local);
    assert_eq!(state.connect_retries.len(), 3);
    assert_eq!(state.connect_retry_set.len(), 3);

    let expected_retry_order = state.connect_retries.iter().copied().collect::<Vec<_>>();
    let mut retry_times = Vec::new();
    for expected_peer in expected_retry_order {
        let deadline = state.retry_not_before.unwrap();
        tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
        send_next_connect_retry(&mut sink, local, &mut state)
            .await
            .unwrap();
        retry_times.push(Instant::now());
        assert_eq!(
            PublicKey::from_hex(&sent_connect_requests(&sink).last().unwrap().to).unwrap(),
            expected_peer
        );
    }
    assert!(state.connect_retries.is_empty());
    assert!(state.connect_retry_set.is_empty());
    for times in retry_times.windows(2) {
        assert!(
            times[1].duration_since(times[0]) >= CONNECT_RETRY_PACE,
            "TTL-expired peers must drain through the existing pace"
        );
    }
    assert_eq!(
        sent_connect_requests(&sink).len(),
        initial.len() + peers.len(),
        "each refusal/TTL ordering must produce exactly one retry"
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn server_cursor_seeds_only_from_verified_snapshot_barrier() {
    // A server_seq frame ahead of the barrier is never acted on and does not
    // seed the cursor; the session restarts for a fresh barrier.
    let mut state = SessionState::new();
    assert_eq!(
        state.observe_server_frame(Some(9), false, b"before-barrier"),
        CursorAction::Close
    );
    assert_eq!(state.server_cursor.expected_next, None);

    let mut state = SessionState::new();
    assert_eq!(
        state.observe_server_frame(Some(9), true, b"snapshot"),
        CursorAction::Process
    );
    assert_eq!(state.server_cursor.expected_next, Some(10));
}

#[test]
fn server_cursor_quarantines_gaps_until_authoritative_snapshot() {
    let mut state = SessionState::new();
    assert_eq!(
        state.observe_server_frame(Some(1), true, b"snapshot-1"),
        CursorAction::Process
    );
    assert_eq!(
        state.observe_server_frame(Some(3), false, b"gap"),
        CursorAction::Close
    );
    // The gap closes the session, so a later frame is never acted on
    // either: it reads as the same gap.
    assert_eq!(
        state.observe_server_frame(Some(4), false, b"after-gap"),
        CursorAction::Close
    );
    assert_eq!(
        state.observe_server_frame(Some(20), true, b"snapshot-20"),
        CursorAction::Process
    );
    assert_eq!(state.server_cursor.expected_next, Some(21));
}

#[tokio::test]
async fn relay_grant_of_seq_targets_exact_pending_open_and_stale_grants_drop() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (response, mut receive) = tokio::sync::oneshot::channel();
    let mut pending = PendingRelayGrants::new();
    assert!(pending
        .insert(
            DecimalString::new("7").unwrap(),
            RelayOpenRequest { peer, response },
        )
        .is_ok());
    let ticket = crate::rdv_relay::relay_ticket_for_test(
        "account".to_string(),
        "wss://relay.example".to_string(),
        false,
        RelayGrant {
            of_seq: None,
            server_seq: DecimalString::new("8").unwrap(),
            pipe_id: "pipe".to_string(),
            relay_url: "wss://relay.example/v1/pipe/pipe".to_string(),
            pipe_token: "token".to_string(),
            side: fed_core::rdv::PipeSide::A,
            peer: peer.to_hex(),
            issued_at_ms: DecimalString::new("1000").unwrap(),
            expires_at_ms: DecimalString::new("61000").unwrap(),
        },
    );
    assert!(pending
        .grant(ticket.clone(), Some("stale"), |_| {})
        .is_none());
    assert!(pending.by_seq.contains_key("7"));

    let wrong_peer = DeviceKeypair::generate().unwrap().public();
    let mut wrong_ticket = ticket.clone();
    crate::rdv_relay::edit_relay_ticket_for_test(&mut wrong_ticket, |_, _, grant| {
        grant.peer = wrong_peer.to_hex();
    });
    assert!(pending.grant(wrong_ticket, Some("7"), |_| {}).is_none());
    assert!(pending.by_seq.contains_key("7"));
    assert_eq!(pending.by_peer.get(&peer).map(String::as_str), Some("7"));
    assert!(matches!(
        receive.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));

    assert!(pending.grant(ticket, Some("7"), |_| {}).is_none());
    assert!(receive.await.unwrap().is_ok());
}

use super::test_log::{install_test_logger, test_log_since, test_records_since};

#[test]
fn signed_payload_refusal_classification_is_structural() {
    let typed = ControlError::SignedPayloadParse(MessageError::Validation(
        "wording is not a refusal tag".into(),
    ));
    let lookalike = ControlError::Protocol(typed.to_string());
    let mut tracker = ConsecutiveDeterministicRefusal::default();
    for _ in 0..DETERMINISTIC_REFUSAL_THRESHOLD {
        assert!(
            !tracker.observe(&lookalike),
            "display text cannot classify a protocol error"
        );
    }
    for count in 1..=DETERMINISTIC_REFUSAL_THRESHOLD {
        assert_eq!(
            tracker.observe(&typed),
            count == DETERMINISTIC_REFUSAL_THRESHOLD
        );
    }
    assert_eq!(
        typed.to_string(),
        "signed payload parse: rdv validation: wording is not a refusal tag"
    );
}

#[test]
fn repeated_identical_control_plane_refusals_surface_a_health_signal() {
    let health = crate::runtime::HealthState::default();
    let mut tracker = ConsecutiveDeterministicRefusal::default();
    let error = ControlError::SignedPayloadParse(MessageError::Validation(
        "candidate list allows at most 4 public".to_string(),
    ));

    assert!(!record_control_failure_health(
        &mut tracker,
        &health,
        &error
    ));
    assert_eq!(
        health.snapshot()["rendezvous"].as_str(),
        Some("unreachable")
    );
    assert!(!record_control_failure_health(
        &mut tracker,
        &health,
        &error
    ));
    assert_eq!(
        health.snapshot()["rendezvous"].as_str(),
        Some("unreachable")
    );
    assert!(record_control_failure_health(&mut tracker, &health, &error));
    assert_eq!(health.snapshot()["rendezvous"].as_str(), Some("refused"));
    assert_eq!(health.status(), (true, true));
}

#[tokio::test]
async fn candidate_update_refusal_reaches_rendezvous_health_after_persistent_retries() {
    let (root, shared, runtime) = test_runtime("candidate-update-refusal-health");
    let account_key = AccountSigningKeyPair::from_seed("test-key", [0x55; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    let error = deliver_server_message(
        &runtime,
        &shared,
        &account_key,
        &mut state,
        &mut sink,
        ServerMessage::Refusal(Refusal {
            server_seq: DecimalString::from(1),
            of_type: "candidate_update".to_string(),
            of_seq: DecimalString::from(2),
            code: "bad_request".to_string(),
            message: "public_candidates must be an array with at most 4 entries".to_string(),
            retry_after_ms: None,
        }),
    )
    .await
    .expect_err("candidate_update refusal must end the session for retry");
    assert!(matches!(error, ControlError::CandidateUpdateRefused(_)));

    let mut tracker = ConsecutiveDeterministicRefusal::default();
    for attempt in 1..DETERMINISTIC_REFUSAL_THRESHOLD {
        assert!(!record_control_failure_health(
            &mut tracker,
            &shared.health,
            &error
        ));
        assert_eq!(
            shared.health.snapshot()["rendezvous"].as_str(),
            Some("unreachable"),
            "attempt {attempt} must surface the failed publication before it is persistent"
        );
    }
    assert!(record_control_failure_health(
        &mut tracker,
        &shared.health,
        &error
    ));
    assert_eq!(
        shared.health.snapshot()["rendezvous"].as_str(),
        Some("refused")
    );
    assert_eq!(shared.health.status(), (true, true));
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn a_single_transport_failure_does_not_surface_as_a_deterministic_refusal() {
    let health = crate::runtime::HealthState::default();
    let mut tracker = ConsecutiveDeterministicRefusal::default();
    let error = ControlError::Protocol("websocket connect: connection reset".to_string());

    assert!(!record_control_failure_health(
        &mut tracker,
        &health,
        &error
    ));
    assert_eq!(
        health.snapshot()["rendezvous"].as_str(),
        Some("unreachable")
    );
    assert_eq!(health.status(), (false, false));
}

/// The shared sink must survive being read: a second read, standing in
/// for a concurrent test reading the same log, still sees the line.
///
/// MUTATION: make `test_records_since` take and clear the log instead of
/// copying it; the second read comes back empty and this fails.
#[test]
fn reading_the_shared_test_log_does_not_consume_it() {
    let log_mark = install_test_logger();
    let marker = format!("log-read-marker-{}", std::process::id());
    tracing::info!(target: "rdv-control", %marker, "a line of this test");
    let first = test_log_since(log_mark);
    let second = test_log_since(log_mark);
    assert!(first.iter().any(|line| line.contains(&marker)));
    assert!(
        second.iter().any(|line| line.contains(&marker)),
        "a read consumed the line: {second:?}"
    );
}

#[test]
fn dropped_registry_row_is_named_in_warning() {
    let log_mark = install_test_logger();
    let local = DeviceKeypair::generate().unwrap().public();
    let mut row = registry_row(local, Vec::new());
    row.name = "oversized-device".to_string();

    log_dropped_registry_rows(std::slice::from_ref(&row), local);
    let records = test_records_since(log_mark);
    let named = records
        .iter()
        .find(|record| {
            record.message.contains("oversized-device")
                && record.message.contains(&row.x25519_pubkey_hex)
        })
        .expect("the dropped row is named in a log line");
    // The component target is what the fleet logger renders as
    // `callosum.rdv-control` and what `CK_LOG` filters on.
    assert_eq!(named.target, "rdv-control");
    assert!(records
        .iter()
        .any(|record| record.message.contains("dropped our own registry row")));
}

fn make_relay_ticket(peer: PublicKey) -> RelayGrantTicket {
    crate::rdv_relay::relay_ticket_for_test(
        "account".to_string(),
        "wss://relay.example".to_string(),
        false,
        RelayGrant {
            of_seq: None,
            server_seq: DecimalString::new("8").unwrap(),
            pipe_id: "pipe".to_string(),
            relay_url: "wss://relay.example/v1/pipe/pipe".to_string(),
            pipe_token: "token".to_string(),
            side: fed_core::rdv::PipeSide::A,
            peer: peer.to_hex(),
            issued_at_ms: DecimalString::new("1000").unwrap(),
            expires_at_ms: DecimalString::new("61000").unwrap(),
        },
    )
}

#[tokio::test]
async fn relay_grant_routed_to_waiter_logs_peer_and_seq() {
    let log_mark = install_test_logger();
    let peer = DeviceKeypair::generate().unwrap().public();
    let (response, receive) = tokio::sync::oneshot::channel();
    let mut pending = PendingRelayGrants::new();
    assert!(pending
        .insert(
            DecimalString::new("7").unwrap(),
            RelayOpenRequest { peer, response },
        )
        .is_ok());

    assert!(pending
        .grant(make_relay_ticket(peer), Some("7"), |_| {})
        .is_none());
    assert!(receive.await.unwrap().is_ok());

    let logs = test_log_since(log_mark);
    let routed = logs
        .iter()
        .find(|line| line.contains("relay_grant routed") && line.contains(&peer.fingerprint()))
        .unwrap_or_else(|| {
            panic!("expected a routed relay_grant log line for this peer, got {logs:?}")
        });
    assert!(
        routed.contains("7"),
        "routed line must name the relay_open seq: {routed}"
    );
}

#[test]
fn relay_grant_with_no_waiter_logs_distinct_stale_line() {
    let log_mark = install_test_logger();
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut pending = PendingRelayGrants::new();

    assert!(pending
        .grant(make_relay_ticket(peer), Some("99"), |_| {})
        .is_none());

    let logs = test_log_since(log_mark);
    let stale = logs
        .iter()
        .find(|line| line.contains("relay_grant discarded") && line.contains(&peer.fingerprint()))
        .unwrap_or_else(|| {
            panic!("expected a discarded relay_grant log line for this peer, got {logs:?}")
        });
    assert!(
        !stale.contains("routed"),
        "the stale line must be distinct from the routed line: {stale}"
    );
}

#[test]
fn server_cursor_drops_exact_digest_duplicates_and_closes_on_a_byte_flip() {
    let mut state = SessionState::new();
    assert_eq!(
        state.observe_server_frame(Some(1), true, b"snapshot"),
        CursorAction::Process
    );
    assert_eq!(
        state.observe_server_frame(Some(2), false, b"next"),
        CursorAction::Process
    );
    let retained = state.server_cursor.seen[&2];
    assert_eq!(retained, FrameDigest::from_bytes(b"next"));
    assert_eq!(
        state.observe_server_frame(Some(2), false, b"next"),
        CursorAction::Drop
    );

    let mut changed = *b"next";
    changed[0] ^= 1;
    assert_eq!(changed.len(), retained.len);
    assert_ne!(FrameDigest::from_bytes(&changed), retained);
    assert_eq!(
        state.observe_server_frame(Some(2), false, &changed),
        CursorAction::Close
    );
}

#[test]
fn server_cursor_window_evicts_oldest_sequence_and_retains_only_fixed_metadata() {
    let mut state = SessionState::new();
    let large_snapshot = vec![b'x'; 64 * 1024];
    assert_eq!(
        state.observe_server_frame(Some(1), true, &large_snapshot),
        CursorAction::Process
    );
    assert_eq!(state.server_cursor.seen[&1].len, large_snapshot.len());
    drop(large_snapshot);
    assert_eq!(std::mem::size_of::<blake3::Hash>(), 32);
    assert_eq!(
        std::mem::size_of::<FrameDigest>(),
        32 + std::mem::size_of::<usize>()
    );

    for server_seq in 2..=(SERVER_CURSOR_WINDOW as u64 + 1) {
        assert_eq!(
            state.observe_server_frame(Some(server_seq), false, &server_seq.to_le_bytes()),
            CursorAction::Process
        );
    }

    assert_eq!(state.server_cursor.seen.len(), SERVER_CURSOR_WINDOW);
    assert_eq!(state.server_cursor.seen_order.len(), SERVER_CURSOR_WINDOW);
    assert_eq!(state.server_cursor.seen_order.front(), Some(&2));
    assert_eq!(
        state.server_cursor.seen_order.back(),
        Some(&(SERVER_CURSOR_WINDOW as u64 + 1))
    );
    assert!(!state.server_cursor.seen.contains_key(&1));
    assert!(state.server_cursor.seen.contains_key(&2));
    assert_eq!(
        state.server_cursor.seen.len() * std::mem::size_of::<FrameDigest>(),
        SERVER_CURSOR_WINDOW * (32 + std::mem::size_of::<usize>())
    );
    assert_eq!(
        state.observe_server_frame(Some(1), false, b"evicted-regression"),
        CursorAction::Drop
    );
}

#[test]
fn server_cursor_snapshot_reset_clears_digest_window_and_order() {
    let mut state = SessionState::new();
    assert_eq!(
        state.observe_server_frame(Some(1), true, b"snapshot-1"),
        CursorAction::Process
    );
    assert_eq!(
        state.observe_server_frame(Some(2), false, b"frame-2"),
        CursorAction::Process
    );
    assert_eq!(
        state.observe_server_frame(Some(4), false, b"gap"),
        CursorAction::Close
    );

    assert_eq!(
        state.observe_server_frame(Some(20), true, b"snapshot-20"),
        CursorAction::Process
    );
    assert_eq!(state.server_cursor.expected_next, Some(21));
    assert_eq!(state.server_cursor.seen.len(), 1);
    assert_eq!(state.server_cursor.seen_order.len(), 1);
    assert_eq!(state.server_cursor.seen_order.front(), Some(&20));
    assert!(state.server_cursor.seen.contains_key(&20));
    assert!(!state.server_cursor.seen.contains_key(&1));
    assert!(!state.server_cursor.seen.contains_key(&2));
}

#[tokio::test]
async fn tombstone_ack_requires_initial_durable_append() {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();

    let (failed_root, failed_shared, failed_runtime) = test_runtime("append-failed");
    failed_shared
        .store
        .fault_hooks()
        .arm(FaultPoint::RdvAppendTombstone);
    let mut failed_sink = RecordingSink::default();
    let error = deliver_tombstone(
        &failed_runtime,
        &failed_shared,
        &account_key,
        peer,
        &mut failed_sink,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, ControlError::TombstoneNotDurable));
    assert!(
        failed_sink.sent.is_empty(),
        "a non-durable tombstone must tear down the control session without an ACK"
    );
    failed_shared.shutdown.cancel();
    drop(failed_runtime);
    drop(failed_shared);
    std::fs::remove_dir_all(failed_root).ok();

    let (durable_root, durable_shared, durable_runtime) = test_runtime("append-durable");
    let mut durable_sink = RecordingSink::default();
    deliver_tombstone(
        &durable_runtime,
        &durable_shared,
        &account_key,
        peer,
        &mut durable_sink,
    )
    .await
    .unwrap();
    assert_eq!(durable_sink.sent.len(), 1);
    let bytes = message_bytes(durable_sink.sent.pop().unwrap()).unwrap();
    assert!(matches!(
        parse_client_message(&bytes).unwrap(),
        ClientMessage::TombstoneAck(_)
    ));
    durable_shared.shutdown.cancel();
    drop(durable_runtime);
    drop(durable_shared);
    std::fs::remove_dir_all(durable_root).ok();
}

#[tokio::test]
async fn authoritative_registry_snapshot_and_delta_each_use_one_transaction() {
    let first = DeviceKeypair::generate().unwrap().public();
    let second = DeviceKeypair::generate().unwrap().public();
    let third = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("t1-single-transaction", Some((first, false)));
    let mut local_row = registry_row(shared.keypair.public(), Vec::new());
    local_row.reenrolled_after_tombstone = true;
    local_row.enrollment_id = "local-reenrollment".into();
    local_row.supersession_generation = Some(DecimalString::from(3));
    let rows = vec![
        registry_row(first, Vec::new()),
        registry_row(second, Vec::new()),
        registry_row(third, Vec::new()),
        local_row,
    ];
    let commits_before = shared.store.durable_transaction_commit_count();

    assert!(runtime.apply_registry_snapshot(&rows, 10).await);

    assert_eq!(
        shared.store.durable_transaction_commit_count() - commits_before,
        1,
        "a multi-peer authoritative snapshot must not open per-peer clear transactions"
    );
    let commits_before = shared.store.durable_transaction_commit_count();
    runtime.apply_registry_row(&rows[0], 11).await.unwrap();
    assert_eq!(
        shared.store.durable_transaction_commit_count() - commits_before,
        1,
        "an authoritative delta must reconcile in its existing transaction"
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn malformed_tombstone_history_refuses_only_its_peer_in_a_bulk_snapshot() {
    let malformed = DeviceKeypair::generate().unwrap().public();
    let valid = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) =
        test_runtime_with_peer("t1-peer-local-validation", Some((malformed, false)));
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO rdv_tombstones
         (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
          record_json, created_ms, supersession_generation)
         VALUES (?1, 'old', '1', '1', 'not-json', 0, '2')",
        rusqlite::params![malformed.to_hex()],
    )
    .unwrap();
    drop(conn);
    let valid_candidates = vec![registry_candidate(
        CandidateKind::Public,
        Some("203.0.113.90:7841"),
        1,
    )];
    let rows = vec![
        registry_row(malformed, Vec::new()),
        registry_row(valid, valid_candidates.clone()),
    ];

    assert!(runtime.apply_registry_snapshot(&rows, 10).await);

    assert_eq!(runtime.tombstoned_for_test(malformed), Some(true));
    assert!(shared.store.rdv_is_tombstoned(malformed).unwrap());
    assert_eq!(
        shared.store.rdv_candidates(valid).unwrap(),
        valid_candidates
    );
    assert_eq!(
        shared
            .store
            .rdv_supersession_for(valid)
            .unwrap()
            .unwrap()
            .superseded_through_generation,
        2,
        "the valid peer in the same snapshot must still commit"
    );
    assert!(!shared.store.rdv_is_tombstoned(valid).unwrap());

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn snapshot_before_backlog_tombstone_resets_empty_history_before_signaling_and_restart() {
    let (root, shared, runtime, peer, tag) = loop {
        let peer = DeviceKeypair::generate().unwrap().public();
        let tag = format!("t1-snapshot-before-backlog-{}", peer.fingerprint());
        let (root, shared, runtime) = test_runtime_with_peer(&tag, Some((peer, true)));
        if lower_pubkey_initiates(shared.keypair.public(), peer) {
            break (root, shared, runtime, peer, tag);
        }
        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    };
    shared
        .store
        .roster_commit(
            peer,
            RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
        )
        .unwrap();
    assert!(shared.store.rdv_tombstones(peer).unwrap().is_empty());

    let pending_before_publication = Arc::new(AtomicBool::new(false));
    runtime.set_before_candidate_refresh_hook({
        let store = Arc::clone(&shared.store);
        let observed = Arc::clone(&pending_before_publication);
        move || {
            let roster = store.roster_entry(peer).unwrap().unwrap();
            assert_eq!(
                roster.provenance,
                Provenance::Local(crate::roster::LocalTrust::Pending)
            );
            assert_eq!(
                roster.reenrollment_enrollment_id.as_deref(),
                Some("replacement-enrollment")
            );
            observed.store(true, Ordering::SeqCst);
        }
    });
    let candidates = vec![registry_candidate(
        CandidateKind::Public,
        Some("203.0.113.91:7841"),
        1,
    )];
    let mut row = registry_row(peer, candidates.clone());
    row.reenrolled_after_tombstone = true;
    row.enrollment_id = "replacement-enrollment".into();
    row.supersession_generation = Some(DecimalString::from(5));
    let mut sink = RecordingSink::default();
    let mut state = SessionState::new();

    handle_signed_payload(
        &mut sink,
        &shared,
        &runtime,
        &mut state,
        SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![row],
        }),
    )
    .await
    .unwrap();

    assert!(pending_before_publication.load(Ordering::SeqCst));
    assert_eq!(runtime.effective_verified(peer), Some(false));
    assert_eq!(shared.store.rdv_candidates(peer).unwrap(), candidates);
    assert_eq!(
        shared
            .store
            .rdv_supersession_for(peer)
            .unwrap()
            .unwrap()
            .superseded_through_generation,
        5
    );
    // The device joined again and has to be paired again before it is asked for
    // its addresses.
    assert!(sent_connect_requests(&sink).is_empty());
    assert_eq!(state.unasked_peers, HashSet::from([peer]));

    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        SignedPayload::Tombstone(Tombstone {
            server_seq: DecimalString::from(2),
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "revoked-enrollment".into(),
            generation: DecimalString::from(1),
            supersession_generation: Some(DecimalString::from(3)),
            issued_at_ms: DecimalString::from(1),
        }),
    )
    .await;
    assert!(!shared.store.rdv_is_tombstoned(peer).unwrap());
    assert!(!shared
        .store
        .roster_entry(peer)
        .unwrap()
        .unwrap()
        .effective_verified());

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    let reopened = FedStore::open(&StorageDescriptor {
        module_id: "fed-rdv-control-test".into(),
        storage_namespace: tag,
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let restarted_roster = reopened.roster_entry(peer).unwrap().unwrap();
    assert_eq!(
        restarted_roster.provenance,
        Provenance::Local(crate::roster::LocalTrust::Pending)
    );
    assert_eq!(
        restarted_roster.reenrollment_enrollment_id.as_deref(),
        Some("replacement-enrollment")
    );
    assert!(!reopened.rdv_is_tombstoned(peer).unwrap());
    drop(reopened);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn malformed_sticky_rows_publish_no_candidates_or_signaling() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime_with_peer("t1-malformed-sticky", Some((peer, true)));
    shared
        .store
        .roster_commit(
            peer,
            RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
        )
        .unwrap();
    let candidates = vec![registry_candidate(
        CandidateKind::Public,
        Some("203.0.113.92:7841"),
        1,
    )];
    let mut sink = RecordingSink::default();
    let mut state = SessionState::new();

    let mut missing_generation = registry_row(peer, candidates.clone());
    missing_generation.reenrolled_after_tombstone = true;
    missing_generation.enrollment_id = "replacement-enrollment".into();
    missing_generation.supersession_generation = None;
    let snapshot_error = handle_signed_payload(
        &mut sink,
        &shared,
        &runtime,
        &mut state,
        SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices: vec![missing_generation],
        }),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        snapshot_error,
        ControlError::RegistrySnapshotNotDurable
    ));

    let mut invalid_generation = registry_row(peer, candidates.clone());
    invalid_generation.reenrolled_after_tombstone = true;
    invalid_generation.enrollment_id = "replacement-enrollment".into();
    invalid_generation.supersession_generation =
        Some(DecimalString::new("18446744073709551616").unwrap());
    let delta_error = handle_signed_payload(
        &mut sink,
        &shared,
        &runtime,
        &mut state,
        SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(2),
            device: invalid_generation,
            change: RegistryChange::Updated,
        }),
    )
    .await
    .unwrap_err();
    assert!(matches!(delta_error, ControlError::RegistryDeltaNotDurable));

    let mut empty_enrollment = registry_row(peer, candidates);
    empty_enrollment.reenrolled_after_tombstone = true;
    empty_enrollment.enrollment_id.clear();
    let delta_error = handle_signed_payload(
        &mut sink,
        &shared,
        &runtime,
        &mut state,
        SignedPayload::RegistryDelta(RegistryDelta {
            server_seq: DecimalString::from(3),
            device: empty_enrollment,
            change: RegistryChange::Updated,
        }),
    )
    .await
    .unwrap_err();
    assert!(matches!(delta_error, ControlError::RegistryDeltaNotDurable));

    assert!(sink.sent.is_empty());
    assert!(shared.store.rdv_candidates(peer).unwrap().is_empty());
    assert!(shared.store.rdv_supersession_for(peer).unwrap().is_none());
    assert!(shared
        .store
        .roster_entry(peer)
        .unwrap()
        .unwrap()
        .effective_verified());

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn authoritative_reenrollment_resets_trust_before_supersession_and_survives_revoke() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime_with_peer("t1-ordered-reset", Some((peer, true)));
    shared
        .store
        .roster_commit(
            peer,
            RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
        )
        .unwrap();
    let tombstone = LocalTombstoneRecord {
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: "old-enrollment".into(),
        generation: DecimalString::from(1),
        supersession_generation: Some(DecimalString::from(3)),
        issued_at_ms: DecimalString::from(1),
    };
    assert!(runtime.apply_tombstone(&tombstone).await);
    assert!(shared.store.rdv_is_tombstoned(peer).unwrap());

    let mut row = registry_row(peer, Vec::new());
    row.enrollment_id = "new-enrollment".into();
    row.supersession_generation = Some(DecimalString::from(5));
    row.reenrolled_after_tombstone = true;
    runtime.apply_registry_row(&row, 10).await.unwrap();
    let pending = shared.store.roster_entry(peer).unwrap().unwrap();
    assert!(!pending.effective_verified());
    assert_eq!(
        pending.reenrollment_enrollment_id.as_deref(),
        Some("new-enrollment")
    );
    assert!(!shared.store.rdv_is_tombstoned(peer).unwrap());
    assert_eq!(runtime.effective_verified(peer), Some(false));

    let ceremony_version = pending.roster_version;
    assert!(shared
        .store
        .roster_compare_and_grant(peer, "new-enrollment", ceremony_version, pending.clone(),)
        .unwrap());
    runtime.refresh_roster_from_store().await;
    assert_eq!(runtime.effective_verified(peer), Some(true));

    let mut candidate_advance = row.clone();
    candidate_advance.supersession_generation = Some(DecimalString::from(6));
    runtime
        .apply_registry_row(&candidate_advance, 11)
        .await
        .unwrap();
    let same_lineage = shared.store.roster_entry(peer).unwrap().unwrap();
    assert!(
        same_lineage.effective_verified(),
        "a same-enrollment candidate generation must not reset re-paired trust"
    );
    assert_eq!(
        shared
            .store
            .rdv_supersession_for(peer)
            .unwrap()
            .unwrap()
            .superseded_through_generation,
        6,
        "the same-lineage row must still advance the durable watermark"
    );

    let mut second = row;
    second.enrollment_id = "second-enrollment".into();
    second.supersession_generation = Some(DecimalString::from(7));
    runtime.apply_registry_row(&second, 11).await.unwrap();
    let pending = shared.store.roster_entry(peer).unwrap().unwrap();
    assert_eq!(
        pending.reenrollment_enrollment_id.as_deref(),
        Some("second-enrollment")
    );
    let second_tombstone = LocalTombstoneRecord {
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: "second-enrollment".into(),
        generation: DecimalString::from(2),
        supersession_generation: Some(DecimalString::from(8)),
        issued_at_ms: DecimalString::from(2),
    };
    assert!(runtime.apply_tombstone(&second_tombstone).await);
    assert!(shared.store.rdv_is_tombstoned(peer).unwrap());

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    let reopened = FedStore::open(&StorageDescriptor {
        module_id: "fed-rdv-control-test".into(),
        storage_namespace: "t1-ordered-reset".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let persisted = reopened.roster_entry(peer).unwrap().unwrap();
    assert!(!persisted.effective_verified());
    assert!(reopened.rdv_is_tombstoned(peer).unwrap());
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn crash_boundary_after_pending_commit_remains_tombstoned_and_unverified() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, runtime) = test_runtime_with_peer("t1-crash-boundary", Some((peer, true)));
    shared
        .store
        .roster_commit(
            peer,
            RosterEntry::local(crate::roster::LocalTrust::Verified, 1),
        )
        .unwrap();
    runtime
        .apply_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "old-enrollment".into(),
            generation: DecimalString::from(1),
            supersession_generation: Some(DecimalString::from(3)),
            issued_at_ms: DecimalString::from(1),
        })
        .await;
    runtime.set_after_roster_downgrade_hook(|| {
        panic!("simulated crash between durable trust reset and supersession clear")
    });
    let mut row = registry_row(peer, Vec::new());
    row.enrollment_id = "new-enrollment".into();
    row.supersession_generation = Some(DecimalString::from(5));
    row.reenrolled_after_tombstone = true;
    let task_runtime = Arc::clone(&runtime);
    let crashed =
        tokio::spawn(async move { task_runtime.apply_registry_row(&row, 10).await }).await;
    assert!(crashed.is_err());
    let persisted = shared.store.roster_entry(peer).unwrap().unwrap();
    assert!(!persisted.effective_verified());
    assert!(shared.store.rdv_is_tombstoned(peer).unwrap());
    assert!(shared.store.rdv_supersession_for(peer).unwrap().is_none());
    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

fn fake_interface_table(default_interface: &str, entries: &[(&str, &[&str])]) -> InterfaceTable {
    InterfaceTable {
        default_interface: default_interface.to_string(),
        interfaces: entries
            .iter()
            .enumerate()
            .map(|(position, (name, addresses))| InterfaceRecord {
                name: (*name).to_string(),
                index: position as u32 + 1,
                addresses: addresses
                    .iter()
                    .map(|address| address.parse().unwrap())
                    .collect(),
                ipv4_subnets: Vec::new(),
                ipv6_subnets: Vec::new(),
                deprecated_addresses: HashSet::new(),
                temporary_addresses: HashSet::new(),
            })
            .collect(),
    }
}

fn listed_v4(interface: &str, index: u32, address: &str, prefix_len: u8) -> ListedAddress {
    ListedAddress {
        interface: interface.into(),
        index,
        network: ListedNetwork::V4(Ipv4Subnet {
            address: address.parse().unwrap(),
            netmask: ipv4_netmask(prefix_len),
        }),
    }
}

fn listed_v6(interface: &str, index: u32, address: &str, prefix_len: u8) -> ListedAddress {
    ListedAddress {
        interface: interface.into(),
        index,
        network: ListedNetwork::V6(Ipv6Network {
            address: address.parse().unwrap(),
            prefix_len: Some(prefix_len),
        }),
    }
}

#[test]
fn listed_addresses_are_grouped_by_interface() {
    let interfaces = group_by_interface([
        listed_v6("wifi", 24, "fd12:3456:789a::44", 64),
        listed_v4("vpn", 0, "10.7.0.2", 32),
        listed_v4("wifi", 4, "192.168.1.44", 24),
        listed_v6("vpn", 9, "fd00::2", 128),
        listed_v6("wifi", 24, "fe80::44", 64),
        listed_v4("wifi", 4, "192.168.2.44", 25),
    ]);
    let v4 = |address: &str, netmask: &str| Ipv4Subnet {
        address: address.parse().unwrap(),
        netmask: netmask.parse().unwrap(),
    };
    let v6 = |address: &str, prefix_len| Ipv6Network {
        address: address.parse().unwrap(),
        prefix_len: Some(prefix_len),
    };
    assert_eq!(
        interfaces,
        [
            NetworkInterface {
                name: "wifi".into(),
                index: 4,
                ipv4: vec![
                    v4("192.168.1.44", "255.255.255.0"),
                    v4("192.168.2.44", "255.255.255.128"),
                ],
                ipv6: vec![v6("fd12:3456:789a::44", 64), v6("fe80::44", 64)],
            },
            NetworkInterface {
                name: "vpn".into(),
                index: 9,
                ipv4: vec![v4("10.7.0.2", "255.255.255.255")],
                ipv6: vec![v6("fd00::2", 128)],
            },
        ],
        "the first address decides the order, and the IPv4 index wins"
    );
}

#[test]
fn alias_labels_belong_to_their_device() {
    let row = |name| listed_v4(without_alias_label(name), 2, "192.168.1.44", 24);
    let interfaces = group_by_interface([
        row("eth0"),
        row("eth0:1"),
        row("eth0.7:web"),
        listed_v6("eth0", 2, "2606:4700::591", 64),
    ]);
    let names: Vec<_> = interfaces.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["eth0", "eth0.7"]);
    assert_eq!(interfaces[0].ipv4.len(), 2);

    // The system reports IPv6 flags for the device, never for a label.
    let stable: IpAddr = "2606:4700::591".parse().unwrap();
    let flags = Ipv6AddressFlagsByInterface {
        observed: Some(HashMap::from([("eth0".into(), HashSet::from([stable]))])),
        ..Default::default()
    };
    let set = set_for_table(interface_table(
        interface_records(interfaces, Ok(flags)),
        None,
    ));
    assert_eq!(
        public_addresses(&set.public_candidates),
        ["[2606:4700::591]:7841"]
    );
}

#[test]
fn prefix_lengths_and_masks_match_what_the_system_means() {
    for (prefix_len, netmask) in [
        (0, "0.0.0.0"),
        (10, "255.192.0.0"),
        (32, "255.255.255.255"),
        (255, "0.0.0.0"),
    ] {
        assert_eq!(ipv4_netmask(prefix_len).to_string(), netmask);
    }
    for (netmask, prefix_len) in [
        ("::", 0),
        ("ffff:ffff:ffff:ffff::", 64),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128),
        ("ffff::ffff", 0),
    ] {
        assert_eq!(ipv6_prefix_len(netmask.parse().unwrap()), prefix_len);
    }
}

/// Nothing about the adapter except its addresses reaches the candidate rules,
/// so an adapter of a type nobody has heard of is published like any other.
#[test]
fn a_tailscale_adapter_is_published_whatever_its_type() {
    let interfaces = group_by_interface([
        listed_v4("lan0", 4, "192.168.1.44", 24),
        listed_v4("tailscale", 53, "100.101.102.103", 32),
        listed_v6("tailscale", 53, "fd7a:115c:a1e0::1234", 128),
    ]);
    let table = interface_table(
        interface_records(interfaces, Ok(Ipv6AddressFlagsByInterface::default())),
        Some("192.168.1.44".parse().unwrap()),
    );
    let own_address = PrivateSubnet::new("fd7a:115c:a1e0::1234".parse().unwrap(), 128).unwrap();
    assert!(
        private_subnets_from_interface_table(&table).contains(&own_address),
        "having this address is what lets the dialer try other tailnet addresses"
    );
    let set = set_for_table(table);
    assert_eq!(
        lan_addresses(&set.lan_candidates),
        [
            "192.168.1.44:7841",
            "100.101.102.103:7841",
            "[fd7a:115c:a1e0::1234]:7841",
        ]
    );
    assert!(set.public_candidates.is_empty());
}

#[test]
fn the_default_interface_is_the_one_with_the_internet_source_address() {
    let records = fake_interface_table(
        "",
        &[
            ("wifi", &["192.168.1.44"]),
            ("vpn", &["10.7.0.2", "fd00::2"]),
        ],
    )
    .interfaces;
    for (source, name) in [
        (Some("10.7.0.2"), "vpn"),
        (Some("192.168.1.44"), "wifi"),
        (Some("172.30.0.1"), ""),
        (None, ""),
    ] {
        let source = source.map(|source| source.parse().unwrap());
        assert_eq!(
            interface_table(records.clone(), source).default_interface,
            name
        );
    }
}

/// Loopback is the one interface that every computer has with the same
/// addresses, so it shows that names, indexes and subnets are read correctly.
#[test]
fn the_real_listing_has_loopback_as_one_interface() {
    let interfaces = network_interfaces().expect("list this computer's interfaces");
    let loopback = interfaces
        .iter()
        .find(|interface| {
            interface.ipv4.contains(&Ipv4Subnet {
                address: Ipv4Addr::LOCALHOST,
                netmask: Ipv4Addr::new(255, 0, 0, 0),
            })
        })
        .unwrap_or_else(|| panic!("no interface has 127.0.0.1/8: {interfaces:?}"));
    assert!(
        loopback.ipv6.contains(&Ipv6Network {
            address: Ipv6Addr::LOCALHOST,
            prefix_len: Some(128),
        }),
        "::1/128 belongs to the same interface: {loopback:?}"
    );
    assert_ne!(loopback.index, 0);
    #[cfg(target_os = "macos")]
    assert_eq!(loopback.name, "lo0");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(loopback.name, "lo");
        let index = fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
        assert_eq!(index.trim(), loopback.index.to_string());
    }
    #[cfg(windows)]
    {
        uuid::Uuid::try_parse(&loopback.name).expect("Windows names an adapter by its GUID");
        winnet::interface_luid(loopback.index).expect("the index names an adapter");
    }
}

#[cfg(windows)]
#[test]
fn windows_lists_deprecated_ipv6_addresses_on_their_adapter() {
    use winnet::{DadState, Ipv6Address, Ipv6Snapshot, SuffixOrigin};

    let row = |address: &str, interface_luid, dad_state| Ipv6Address {
        address: address.parse().unwrap(),
        interface_luid,
        dad_state,
        suffix_origin: SuffixOrigin::LinkLayerAddress,
        preferred_lifetime: 0,
    };
    let mut interfaces = group_by_interface([
        listed_v6("lan0", 4, "fd12:3456:789a::44", 64),
        listed_v6("vpn", 9, "fd00::2", 128),
    ]);
    let snapshot = Ipv6Snapshot {
        addresses: vec![
            row("fd12:3456:789a::44", 40, DadState::Deprecated),
            row("fd12:3456:789b::44", 40, DadState::Deprecated),
            row("fd12:3456:789c::44", 40, DadState::Tentative),
            row("fd12:3456:789d::44", 70, DadState::Deprecated),
        ],
        interface_luids: HashMap::from([(4, 40), (9, 90)]),
    };
    add_deprecated_ipv6(&mut interfaces, &snapshot);
    assert_eq!(
        interfaces[0].ipv6[1..],
        [Ipv6Network {
            address: "fd12:3456:789b::44".parse().unwrap(),
            prefix_len: None,
        }]
    );
    assert_eq!(interfaces[1].ipv6.len(), 1);
    let records = interface_records(interfaces, Ok(Ipv6AddressFlagsByInterface::default()));
    assert_eq!(records[0].addresses.len(), 2);
    assert_eq!(
        records[0].ipv6_subnets.len(),
        1,
        "an address without a prefix length adds no subnet"
    );
}

#[test]
fn a_failed_interface_listing_keeps_the_published_candidates() {
    let keypair = DeviceKeypair::generate().unwrap();
    let published = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
    let mut state = CandidatePublicationState {
        last_published: Some(published.clone()),
        ..Default::default()
    };
    let mut cache = InterfaceCache::default();
    for _ in 0..3 {
        let result = publish_changed_local_candidates(
            &mut state,
            CandidatePublicationMode::Settle,
            false,
            keypair.public(),
            &mut RecordingMdnsPublisher::default(),
            || {
                local_candidate_advertisement(
                    Some("0.0.0.0:7841"),
                    ListenerFamilies {
                        ipv4: true,
                        ipv6: false,
                    },
                    Err(CandidateEnumerationError::Other("no buffer".into())),
                    &mut cache,
                )
                .map(|(candidates, _)| candidates)
            },
        );
        assert!(result.is_err());
    }
    assert_eq!(state.last_published, Some(published));
    assert!(state.pending.is_none(), "a failure withdraws nothing later");
}

#[test]
fn no_default_route_still_publishes_private_interfaces() {
    let table = interface_table(
        interface_records(
            group_by_interface([listed_v4("lan0", 4, "192.168.1.44", 24)]),
            Ok(Ipv6AddressFlagsByInterface::default()),
        ),
        None,
    );
    assert!(table.default_interface.is_empty());
    assert_eq!(
        table.interfaces[0].ipv4_subnets[0].network(),
        "192.168.1.0".parse::<Ipv4Addr>().unwrap()
    );
    assert!(table.interfaces[0].ipv4_subnets[0].contains("192.168.1.1".parse().unwrap()));
    let set = set_for_table(table);
    assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.1.44:7841"]);
}

#[test]
fn linux_ipv6_flag_classification_covers_temporary_and_deprecated_lifetimes() {
    assert_eq!(classify_linux_ipv6_flags(0, Some(60)), (false, false));
    assert_eq!(classify_linux_ipv6_flags(0x01, Some(60)), (true, false));
    assert_eq!(classify_linux_ipv6_flags(0x20, Some(60)), (false, true));
    assert_eq!(classify_linux_ipv6_flags(0, Some(0)), (false, true));
    assert_eq!(classify_linux_ipv6_flags(0x21, None), (true, true));
    assert_eq!(classify_linux_ipv6_flags(0x80, None), (false, false));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_ipv6_netlink_attributes_prefer_the_local_address() {
    use netlink_packet_route::{address::nlas::Nla, AddressMessage};
    use std::net::Ipv6Addr;

    let local: Ipv6Addr = "fd12:3456:789a::19".parse().unwrap();
    let peer: Ipv6Addr = "fd12:3456:789a::20".parse().unwrap();
    for (nlas, expected) in [
        (vec![Nla::Address(local.octets().to_vec())], local),
        (vec![Nla::Local(local.octets().to_vec())], local),
        (
            vec![
                Nla::Local(local.octets().to_vec()),
                Nla::Address(peer.octets().to_vec()),
            ],
            local,
        ),
        (
            vec![
                Nla::Address(peer.octets().to_vec()),
                Nla::Local(local.octets().to_vec()),
            ],
            local,
        ),
    ] {
        let mut row = AddressMessage::default();
        row.nlas = nlas;
        let mut result = Ipv6AddressFlagsByInterface::default();
        record_linux_ipv6_row(&mut result, "test0", row).unwrap();
        assert_eq!(
            result.observed.unwrap()["test0"],
            HashSet::from([IpAddr::V6(expected)])
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_native_ipv6_flag_dump_is_complete() {
    let interfaces = network_interfaces().unwrap();
    let flags =
        ipv6_address_flags_by_interface(&interfaces).expect("native rtnetlink dump succeeds");
    let observed = flags
        .observed
        .expect("native reader records address coverage");
    // Loopback is stable on isolated hosts too, so this assertion cannot
    // pass solely because the candidate list happens to be empty.
    assert!(observed
        .values()
        .any(|addresses| addresses.contains(&"::1".parse::<IpAddr>().unwrap())));
}

#[cfg(windows)]
#[test]
fn windows_candidate_native_flags_can_read_windows_address_table() {
    let interfaces = network_interfaces().unwrap();
    assert!(ipv6_address_flags_by_interface(&interfaces)
        .unwrap()
        .observed
        .is_some());
}

#[cfg(windows)]
#[test]
fn windows_candidate_flags_withhold_temporary_and_unclassified_addresses() {
    use winnet::{DadState, Ipv6Address, SuffixOrigin};

    let mut row = Ipv6Address {
        address: "fd12:3456:789a::19".parse().unwrap(),
        interface_luid: 7,
        dad_state: DadState::Preferred,
        suffix_origin: SuffixOrigin::Manual,
        preferred_lifetime: 60,
    };
    assert_eq!(classify_windows_ipv6_flags(&row), Some((false, false)));
    row.suffix_origin = SuffixOrigin::Random;
    assert_eq!(classify_windows_ipv6_flags(&row), Some((true, false)));
    row.suffix_origin = SuffixOrigin::Unknown;
    assert_eq!(classify_windows_ipv6_flags(&row), None);
    row.suffix_origin = SuffixOrigin::Manual;
    row.dad_state = DadState::Tentative;
    assert_eq!(classify_windows_ipv6_flags(&row), None);
    row.dad_state = DadState::Deprecated;
    assert_eq!(classify_windows_ipv6_flags(&row), Some((false, true)));
}

#[test]
fn ipv4_wildcard_never_publishes_ipv6() {
    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Ok(fake_interface_table(
            "lan0",
            &[(
                "lan0",
                &["192.168.1.44", "fd00::1", "2606:4700::1", "8.8.8.8"],
            )],
        ))
    })
    .unwrap();
    assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.1.44:7841"]);
    assert_eq!(public_addresses(&set.public_candidates), ["8.8.8.8:7841"]);
}

#[tokio::test]
async fn dual_stack_wildcard_accepts_ipv4_connection() {
    let listener = listen_on_socket(bind_candidate_socket("[::]:0").unwrap()).unwrap();
    let families = ListenerFamilies::from_socket(&listener).unwrap();
    assert!(
        families.ipv4 && families.ipv6,
        "IPv6 wildcard must explicitly request dual-stack"
    );
    let port = listener.local_addr().unwrap().port();
    let client = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
    )
    .await
    .expect("IPv4 loopback test client did not connect")
    .unwrap();
    let (_, peer) = tokio::time::timeout(Duration::from_secs(30), listener.accept())
        .await
        .expect("dual-stack listener did not accept the IPv4 loopback client")
        .unwrap();
    assert!(peer.ip().to_canonical().is_loopback());
    drop(client);
    let client = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::net::TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)),
    )
    .await
    .expect("IPv6 loopback test client did not connect")
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(30), listener.accept())
        .await
        .expect("dual-stack listener did not accept the IPv6 loopback client")
        .unwrap();
    drop(client);
}

#[tokio::test]
async fn live_ipv6_only_socket_withholds_ipv4_candidates() {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    socket.set_only_v6(true).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket
        .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    socket.listen(16).unwrap();
    let listener = tokio::net::TcpListener::from_std(socket.into()).unwrap();
    let mut candidates = set_for_table(fake_interface_table(
        "lan0",
        &[("lan0", &["192.168.1.44", "fd00::1"])],
    ));
    retain_listener_families(
        &mut candidates,
        ListenerFamilies::from_socket(&listener).unwrap(),
    );
    assert_eq!(
        lan_addresses(&candidates.lan_candidates),
        ["[fd00::1]:7841"]
    );
}

/// What startup announces comes from the listener it opened. After a failed
/// bind there is none, so the advertisement carries no LAN or public
/// candidates, mDNS stays off and no router port is mapped, for an interface
/// table where an open listener on the default address announces all three.
#[tokio::test]
async fn failed_startup_bind_announces_no_candidates_mdns_or_port_mapping() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let health = Arc::new(crate::runtime::HealthState::default());
    let startup = bind_startup_listener(Some(&address), &health)
        .await
        .expect("a taken listen port must not stop startup");
    assert!(startup.listener.is_none());
    assert!(health.status().1, "a failed bind degrades health");
    let table = fake_interface_table("lan0", &[("lan0", &["192.168.1.44", "8.8.8.8"])]);
    let announce = |bound: &BoundListener| {
        let set = local_candidate_advertisement_from_table(
            bound.address(),
            bound.families,
            &table,
            Some("lan0"),
        )
        .unwrap();
        let owned =
            |addresses: Vec<&str>| addresses.into_iter().map(str::to_owned).collect::<Vec<_>>();
        (
            owned(lan_addresses(&set.lan_candidates)),
            owned(public_addresses(&set.public_candidates)),
            bound.announces_on_local_network(true),
            bound.port_to_map(),
        )
    };
    assert_eq!(
        announce(&startup.bound.borrow()),
        (Vec::<String>::new(), Vec::<String>::new(), false, None)
    );

    let open = BoundListener {
        address: Some(crate::settings::DEFAULT_LISTEN_ADDRESS.into()),
        families: ListenerFamilies {
            ipv4: true,
            ipv6: false,
        },
        listening: true,
    };
    assert_eq!(
        announce(&open),
        (
            vec!["192.168.1.44:7841".to_owned()],
            vec!["8.8.8.8:7841".to_owned()],
            true,
            Some(7841)
        )
    );
    drop(taken);
}

/// The configured listen address may name a port another program holds, so
/// only startup's bind may read it. Candidates, mDNS and router port mapping
/// must take the address from `BoundListener`; a read of the setting anywhere
/// else would announce, and forward through the router, a port nobody of ours
/// listens on.
#[test]
fn only_startup_reads_the_configured_listen_address() {
    fn scan(dir: &std::path::Path, reads: &mut Vec<(String, usize)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, reads);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".rs") || name.contains("test") {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            let count = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .filter(|line| line.contains("profile.listen_addr"))
                .count();
            if count > 0 {
                reads.push((name, count));
            }
        }
    }
    let mut reads = Vec::new();
    for sources in crate::source_scan_context::program_source_dirs() {
        scan(&sources, &mut reads);
    }
    // main.rs copies the setting into the profile and hands it to the bind.
    assert_eq!(reads, [("main.rs".to_owned(), 2)]);
}

#[test]
fn credential_protection_precedes_secret_write_and_replacement() {
    let root = std::env::temp_dir().join(format!("rdv-protect-{}", rand::rng().random::<u64>()));
    fs::create_dir_all(&root).unwrap();
    let path = root.join("credential.json");
    fs::write(&path, b"previous credential").unwrap();
    let credential = RendezvousCredential {
        device_token: "bearer-secret".into(),
        account_signing_key: AccountSigningKeyPin {
            key_id: "key".into(),
            ed25519_pubkey_hex: "ab".repeat(32),
        },
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    let result = write_credential_locked_with(&path, &credential, |temporary| {
        assert!(
            fs::read(temporary).unwrap().is_empty(),
            "protection must precede any secret bytes"
        );
        Err("injected protection failure".into())
    });
    assert_eq!(result.unwrap_err(), "injected protection failure");
    assert_eq!(fs::read(&path).unwrap(), b"previous credential");
    fs::remove_dir_all(root).ok();
}

fn lan_addresses(candidates: &[LanCandidate]) -> Vec<&str> {
    candidates
        .iter()
        .map(|candidate| candidate.addr.as_str())
        .collect()
}

#[test]
fn observed_private_subnets_publish_all_interfaces_and_ula_prefixes() {
    let make_interface = |index, name: &str, ipv4: &str, ipv6: &str| {
        [
            listed_v4(name, index, ipv4, 24),
            listed_v6(name, index, ipv6, 64),
        ]
    };
    let table = InterfaceTable {
        default_interface: "en0".into(),
        interfaces: interface_records(
            group_by_interface(
                [
                    make_interface(1, "en0", "192.168.1.44", "fd12:3456:789a::44"),
                    make_interface(2, "bridge0", "10.20.3.8", "fd12:3456:789b::8"),
                    make_interface(3, "en1", "8.8.8.8", "2606:4700::8"),
                    make_interface(4, "en2", "127.0.0.1", "fe80::8"),
                ]
                .into_iter()
                .flatten(),
            ),
            Ok(Ipv6AddressFlagsByInterface::default()),
        ),
    };
    let expected = vec![
        PrivateSubnet::new("192.168.1.0".parse().unwrap(), 24).unwrap(),
        PrivateSubnet::new("fd12:3456:789a::".parse().unwrap(), 64).unwrap(),
        PrivateSubnet::new("10.20.3.0".parse().unwrap(), 24).unwrap(),
        PrivateSubnet::new("fd12:3456:789b::".parse().unwrap(), 64).unwrap(),
    ];
    let (updates, receiver) = watch::channel(Vec::new());
    publish_private_subnets(&updates, &table);
    assert_eq!(
        *receiver.borrow(),
        expected,
        "dialer must observe every private interface prefix from the advertiser's table"
    );
    publish_private_subnets(
        &updates,
        &InterfaceTable {
            default_interface: String::new(),
            interfaces: Vec::new(),
        },
    );
    assert!(
        receiver.borrow().is_empty(),
        "old private subnets must be withdrawn when interfaces disappear"
    );
}

fn public_addresses(candidates: &[PublicCandidate]) -> Vec<&str> {
    candidates
        .iter()
        .map(|candidate| candidate.addr.as_str())
        .collect()
}

/// Runs the advertisement against THIS MACHINE'S REAL INTERFACES, not a
/// fixture.
///
/// Every other test here supplies a hand-written interface table, so they
/// all verify the FILTERING RULES against what their author believed the
/// machine looks like. None of them execute `enumerate_interface_table`,
/// which is the half that reads the operating system -- so a change that
/// broke real enumeration (a dependency behaving differently, a default
/// route that cannot be resolved) would leave all of them green while the
/// daemon advertised nothing.
///
/// The assertions are deliberately environment-independent, because a test
/// that pins this machine's addresses would fail on any other host and be
/// deleted rather than fixed. What is asserted is the SHAPE the rules must
/// produce whatever the machine looks like:
///   - enumeration succeeds even without a default route;
///   - the declared port is carried through;
///   - nothing loopback, link-local, or unspecified is ever advertised;
///   - every advertised address is one the machine actually holds.
///
/// The last one is the load-bearing assertion: it fails if the builder ever
/// synthesises an address rather than reporting a real one.
///
/// KNOWN LIMIT, because this test's strength varies by host: on a machine
/// whose only addresses are loopback or link-local the advertised list is
/// legitimately empty, and the per-candidate assertions below never
/// execute. What still holds everywhere is the part above the loop --
/// enumeration succeeds without requiring a default route, which is the half
/// no fixture test reaches. Do not repair that by asserting a non-empty
/// list: that pins an environment rather than a rule, and the next person
/// to run this on a container would delete the test instead of fixing it.
#[test]
fn advertisement_against_the_real_interface_table_is_well_formed() {
    let table = match enumerate_interface_table() {
        Ok(table) => table,
        Err(error) => panic!("real interface enumeration must succeed: {error}"),
    };
    assert!(
        !table.interfaces.is_empty(),
        "the OS interface list includes loopback"
    );

    let held: HashSet<IpAddr> = table
        .interfaces
        .iter()
        .flat_map(|interface| interface.addresses.iter().copied())
        .collect();

    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();
    assert_eq!(
        set.listen_port, 7841,
        "the declared port must be carried through"
    );

    let advertised: Vec<&str> = lan_addresses(&set.lan_candidates)
        .into_iter()
        .chain(public_addresses(&set.public_candidates))
        .collect();

    for addr in &advertised {
        let socket: SocketAddr = addr
            .parse()
            .unwrap_or_else(|_| panic!("advertised candidate must parse as a socket: {addr}"));
        assert_eq!(socket.port(), 7841, "advertised port must match: {addr}");
        let ip = socket.ip();
        assert!(!ip.is_loopback(), "loopback must never be advertised: {ip}");
        assert!(
            !ip.is_unspecified(),
            "the wildcard must never be advertised: {ip}"
        );
        if let IpAddr::V6(v6) = ip {
            assert!(
                !(v6.segments()[0] & 0xffc0 == 0xfe80),
                "link-local must never be advertised: {ip}"
            );
        }
        assert!(
            held.contains(&ip),
            "advertised an address this machine does not hold: {ip}"
        );
    }
}

#[test]
fn non_default_wifi_address_is_published_when_a_tunnel_has_the_default_route() {
    let table = fake_interface_table(
        "utun6",
        &[("utun6", &["198.18.0.1"]), ("en0", &["192.168.3.4"])],
    );
    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();

    assert_eq!(set.listen_port, 7841);
    assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.3.4:7841"]);
    assert!(set.public_candidates.is_empty());

    let advertisement =
        MdnsAdvertisement::from_candidates(&set, DeviceKeypair::generate().unwrap().public())
            .expect("the Wi-Fi candidate must make an mDNS advertisement");
    assert_eq!(
        advertisement.addresses,
        ["192.168.3.4".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn default_route_candidates_rank_above_non_default_candidates() {
    let table = fake_interface_table("en0", &[("en0", &["10.0.0.9"]), ("en1", &["10.0.0.8"])]);
    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();

    assert_eq!(
        lan_addresses(&set.lan_candidates),
        ["10.0.0.9:7841", "10.0.0.8:7841"],
        "the default-route address must win before deterministic address order"
    );
}

#[test]
fn non_default_bridge_addresses_are_published_for_bridge_peers() {
    let table = fake_interface_table(
        "en0",
        &[("en0", &["10.0.0.8"]), ("docker0", &["172.17.0.1"])],
    );
    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();

    // A peer dials only candidates on its own subnet. Publishing the bridge
    // address therefore serves peers on that bridge without causing peers on
    // another LAN to try it.
    assert_eq!(
        lan_addresses(&set.lan_candidates),
        ["10.0.0.8:7841", "172.17.0.1:7841"]
    );
}

#[test]
fn ipv4_network_and_broadcast_addresses_are_not_lan_candidates() {
    for (address, prefix, should_publish) in [
        ("192.168.215.0", 24, false),
        ("192.168.215.255", 24, false),
        ("192.168.215.42", 24, true),
        ("192.168.215.0", 30, false),
        ("192.168.215.3", 30, false),
        ("192.168.215.0", 31, true),
        ("192.168.215.1", 31, true),
        ("192.168.215.254", 31, true),
        ("192.168.215.255", 31, true),
        ("192.168.215.0", 32, true),
        ("192.168.215.255", 32, true),
        ("192.168.215.0", 16, true),
        ("192.168.215.255", 16, true),
        ("192.168.0.0", 16, false),
        ("192.168.255.255", 16, false),
    ] {
        let interfaces = interface_records(
            group_by_interface([listed_v4("bridge103", 103, address, prefix)]),
            Ok(Ipv6AddressFlagsByInterface::default()),
        );
        assert_eq!(interfaces[0].addresses.len(), 1);
        assert_eq!(interfaces[0].ipv4_subnets[0].prefix_len(), prefix);
        let table = InterfaceTable {
            default_interface: "en0".to_string(),
            interfaces,
        };
        let (port, lan, public) = candidates_from_interface_table(7841, &table);
        assert_eq!(port, 7841);
        assert!(public.is_empty());
        if should_publish {
            assert_eq!(
                lan_addresses(&lan),
                [format!("{address}:7841")],
                "host address must remain published: {address}/{prefix}"
            );
        } else {
            assert!(
                lan.is_empty(),
                "IPv4 network or broadcast address must not be published: {address}/{prefix}"
            );
        }
    }
}

#[test]
fn ipv4_link_local_is_excluded_even_when_lan_predicate_accepts_it() {
    let link_local: IpAddr = "169.254.168.3".parse().unwrap();
    assert!(is_lan_advertisable(link_local));
    let table = fake_interface_table("en0", &[("en0", &["169.254.168.3"])]);

    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();

    assert!(set.lan_candidates.is_empty());
    assert!(set.public_candidates.is_empty());
}

#[test]
fn mdns_advertisement_carries_lan_addresses_only() {
    let set = CandidateSet {
        listen_port: 7841,
        lan_candidates: vec![LanCandidate {
            addr: "192.168.3.29:7841".to_string(),
        }],
        public_candidates: vec![PublicCandidate {
            addr: "203.0.113.219:7841".to_string(),
        }],
        inventory_lan_addrs: Vec::new(),
    };
    let advert =
        MdnsAdvertisement::from_candidates(&set, DeviceKeypair::generate().unwrap().public())
            .unwrap();
    assert_eq!(
        advert.addresses,
        vec!["192.168.3.29".parse::<IpAddr>().unwrap()],
        "a public candidate must not resolve from a link-scoped record"
    );
}

#[test]
fn ipv6_link_local_is_excluded_even_when_lan_predicate_accepts_it() {
    let link_local: IpAddr = "fe80::1".parse().unwrap();
    assert!(is_lan_advertisable(link_local));
    let table = fake_interface_table("en0", &[("en0", &["fe80::1"])]);

    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();

    assert!(set.lan_candidates.is_empty());
    assert!(set.public_candidates.is_empty());
}

#[test]
fn concrete_listen_addr_skips_enumeration() {
    let enumerated = Cell::new(false);
    let set = candidate_advertisement_from_listen_addr(Some("192.168.1.44:7841"), || {
        enumerated.set(true);
        Err(CandidateEnumerationError::Other(
            "must not enumerate a concrete address".to_string(),
        ))
    })
    .unwrap();

    assert_eq!(set.listen_port, 7841);
    assert_eq!(lan_addresses(&set.lan_candidates), ["192.168.1.44:7841"]);
    assert!(set.public_candidates.is_empty());
    assert!(!enumerated.get());
}

#[test]
fn enumeration_failure_is_reported_as_an_error() {
    let result = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Err(CandidateEnumerationError::Other(
            "synthetic enumeration failure".to_string(),
        ))
    });

    assert!(result.is_err());
}

#[test]
fn ephemeral_port_publishes_no_candidates() {
    let table = fake_interface_table("en0", &[("en0", &["192.168.1.44", "2606:4700::1"])]);
    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:0"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();

    assert_eq!(set.listen_port, 0);
    assert!(set.lan_candidates.is_empty());
    assert!(set.public_candidates.is_empty());
}

#[test]
fn refresh_reenumerates_changed_interface_table() {
    let first = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
    let second = fake_interface_table("en0", &[("en0", &["192.168.1.45"])]);
    let first_advertisement =
        candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(first)
        })
        .unwrap();
    let second_advertisement =
        candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
            Ok::<_, CandidateEnumerationError>(second)
        })
        .unwrap();

    assert_eq!(
        lan_addresses(&first_advertisement.lan_candidates),
        ["192.168.1.44:7841"]
    );
    assert_eq!(
        lan_addresses(&second_advertisement.lan_candidates),
        ["192.168.1.45:7841"]
    );
    assert!(!lan_addresses(&second_advertisement.lan_candidates).contains(&"192.168.1.44:7841"));
}

#[derive(Default)]
struct RecordingMdnsPublisher {
    advertisements: Vec<MdnsAdvertisement>,
    withdrawals: usize,
}

impl MdnsPublisher for RecordingMdnsPublisher {
    fn set_advertisement(
        &mut self,
        advertisement: Option<MdnsAdvertisement>,
    ) -> MdnsPublicationOutcome {
        match advertisement {
            Some(advertisement) => {
                self.advertisements.push(advertisement);
                MdnsPublicationOutcome::Registered
            }
            None => {
                self.withdrawals += 1;
                MdnsPublicationOutcome::Withdrawn
            }
        }
    }
}

#[test]
fn failed_mdns_registration_is_retried_without_republishing_cloud_candidates() {
    #[derive(Default)]
    struct FailOnce(usize);

    impl MdnsPublisher for FailOnce {
        fn set_advertisement(
            &mut self,
            advertisement: Option<MdnsAdvertisement>,
        ) -> MdnsPublicationOutcome {
            assert!(advertisement.is_some());
            self.0 += 1;
            if self.0 == 1 {
                MdnsPublicationOutcome::Failed
            } else {
                MdnsPublicationOutcome::Registered
            }
        }
    }

    let candidates = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
    let key = DeviceKeypair::generate().unwrap().public();
    let mut publisher = FailOnce::default();
    let mut state = CandidatePublicationState::default();
    let mut poll = || {
        publish_changed_local_candidates(
            &mut state,
            CandidatePublicationMode::Settle,
            true,
            key,
            &mut publisher,
            || Ok(candidates.clone()),
        )
        .unwrap()
    };
    assert!(
        poll().is_some(),
        "mDNS must not block first publication to the cloud"
    );
    assert!(
        poll().is_none(),
        "retrying mDNS must not republish cloud candidates"
    );
    assert!(poll().is_none());
    assert_eq!(
        publisher.0, 2,
        "retry the failure once, not every unchanged poll"
    );
}

#[test]
fn mdns_start_failure_backs_off_before_retrying() {
    let mut publisher = LocalMdnsPublisher::new(true);
    let now = Instant::now();
    let mut starts = 0;
    let mut fail = || {
        starts += 1;
        Err(mdns_sd::Error::Msg("mDNS start failed".into()))
    };
    let first_retry = now + CANDIDATE_REFRESH_INTERVAL;
    publisher.try_start(now, &mut fail);
    publisher.try_start(now, &mut fail);
    publisher.try_start(first_retry, &mut fail);
    publisher.try_start(first_retry + CANDIDATE_REFRESH_INTERVAL, &mut fail);
    assert_eq!(starts, 2, "the second failure doubles the delay");
    assert!(matches!(publisher, LocalMdnsPublisher::Starting { .. }));
}

/// Builds the `CandidateSet` the real enumeration path would produce for a
/// given interface table, so mDNS and cloud publication exercise the same
/// builder rather than a hand-rolled second one.
fn set_for_table(table: InterfaceTable) -> CandidateSet {
    candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap()
}

/// A failed IPv6 flag read withholds every IPv6 address (unknown status
/// is not "not temporary") while IPv4 publishes unchanged; a successful
/// read with no flags withholds nothing. Both arms, so a builder that
/// withheld everything or nothing cannot pass.
#[test]
fn unreadable_ipv6_flags_withhold_every_ipv6_address_but_keep_ipv4() {
    let interfaces = || {
        group_by_interface([
            listed_v4("en0", 4, "192.168.1.44", 24),
            listed_v6("en0", 4, "2606:4700::591", 64),
            listed_v6("en0", 4, "2606:4700::140c", 64),
        ])
    };

    let failed = interface_records(interfaces(), Err("ifconfig exited 1".to_string()));
    let withheld = &failed[0].temporary_addresses;
    assert_eq!(
        withheld.len(),
        2,
        "every IPv6 address is withheld: {withheld:?}"
    );
    assert!(withheld.contains(&"2606:4700::591".parse::<IpAddr>().unwrap()));
    assert!(withheld.contains(&"2606:4700::140c".parse::<IpAddr>().unwrap()));
    assert!(
        !withheld.contains(&"192.168.1.44".parse::<IpAddr>().unwrap()),
        "IPv4 is unaffected by an IPv6 flag read failure"
    );
    assert_eq!(
        failed[0].addresses.len(),
        3,
        "the address list itself is intact"
    );
    let table = InterfaceTable {
        default_interface: "en0".into(),
        interfaces: failed,
    };
    assert_eq!(
        lan_addresses(&set_for_table(table.clone()).lan_candidates),
        ["192.168.1.44:7841"]
    );
    let concrete =
        candidate_advertisement_from_listen_addr(Some("[2606:4700::591]:7841"), || Ok(table))
            .unwrap();
    assert!(
        concrete.public_candidates.is_empty(),
        "concrete IPv6 also requires readable flags"
    );

    let succeeded = interface_records(interfaces(), Ok(Ipv6AddressFlagsByInterface::default()));
    assert!(
        succeeded[0].temporary_addresses.is_empty(),
        "a successful read reporting no flags withholds nothing"
    );
    let stable: IpAddr = "2606:4700::591".parse().unwrap();
    let raced = interface_records(
        interfaces(),
        Ok(Ipv6AddressFlagsByInterface {
            observed: Some(HashMap::from([("en0".into(), HashSet::from([stable]))])),
            ..Default::default()
        }),
    );
    assert!(!raced[0].temporary_addresses.contains(&stable));
    assert!(
        raced[0]
            .temporary_addresses
            .contains(&"2606:4700::140c".parse::<IpAddr>().unwrap()),
        "an address added after the flag snapshot still has unknown status"
    );
}

#[test]
fn temporary_ipv6_addresses_are_excluded_from_candidates() {
    let stable = "2606:4700::591";
    let temporary = "2606:4700::140c";
    let mut table = fake_interface_table("en0", &[("en0", &[stable, temporary])]);
    table.interfaces[0]
        .temporary_addresses
        .insert(temporary.parse().unwrap());

    let set = set_for_table(table);
    let public = public_addresses(&set.public_candidates);
    assert!(public.contains(&"[2606:4700::591]:7841"));
    assert!(
        !public.contains(&"[2606:4700::140c]:7841"),
        "temporary IPv6 addresses must not be cloud dial candidates"
    );
}

#[test]
fn temporary_ipv6_addresses_are_excluded_from_mdns_advertisements() {
    // Unique-local addresses: the mDNS record is LAN-only, so a global
    // (public-class) fixture would never reach it regardless of the
    // temporary flag and the assertion would test the wrong exclusion.
    let stable = "fd34:46ec:986e:6900::591";
    let temporary = "fd34:46ec:986e:6900::140c";
    let mut table = fake_interface_table("en0", &[("en0", &[stable, temporary])]);
    table.interfaces[0]
        .temporary_addresses
        .insert(temporary.parse().unwrap());
    let keypair = DeviceKeypair::generate().unwrap();
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();

    let published = publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(set_for_table(table)),
    )
    .unwrap();

    assert!(
        published.is_some(),
        "the initial candidate set must publish"
    );
    assert_eq!(
        mdns.advertisements[0].addresses,
        [stable.parse::<IpAddr>().unwrap()],
        "mDNS must consume the same filtered candidate set as cloud publication"
    );
}

#[test]
fn initial_candidate_enumeration_publishes_immediately() {
    let keypair = DeviceKeypair::generate().unwrap();
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();
    let initial = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));

    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        false,
        keypair.public(),
        &mut mdns,
        || Ok(initial.clone()),
    )
    .unwrap()
    .is_some());
    assert_eq!(candidate_publication.last_published, Some(initial));
    assert!(candidate_publication.pending.is_none());
}

#[test]
fn candidate_set_flap_does_not_publish() {
    let keypair = DeviceKeypair::generate().unwrap();
    let first = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
    let changed = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();

    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(first.clone()),
    )
    .unwrap()
    .is_some());
    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(changed),
    )
    .unwrap()
    .is_none());
    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(first.clone()),
    )
    .unwrap()
    .is_none());

    assert_eq!(candidate_publication.last_published, Some(first));
    assert!(candidate_publication.pending.is_none());
    assert_eq!(mdns.advertisements.len(), 1);
}

#[test]
fn candidate_publication_compares_only_the_ordered_wire_prefix() {
    let candidates = CandidateSet {
        listen_port: 7841,
        lan_candidates: Vec::new(),
        public_candidates: (1..=MAX_PUBLIC_CANDIDATES + 1)
            .map(|host| PublicCandidate {
                addr: format!("8.8.8.{host}:7841"),
            })
            .collect(),
        inventory_lan_addrs: Vec::new(),
    };
    let mut state = CandidatePublicationState::default();
    let key = DeviceKeypair::generate().unwrap().public();
    let mut mdns = RecordingMdnsPublisher::default();
    let mut poll = |candidates: &CandidateSet| {
        publish_changed_local_candidates(
            &mut state,
            CandidatePublicationMode::Settle,
            false,
            key,
            &mut mdns,
            || Ok(candidates.clone()),
        )
        .unwrap()
    };
    assert!(poll(&candidates).is_some());

    let mut promoted = candidates.clone();
    promoted.public_candidates.swap(0, MAX_PUBLIC_CANDIDATES);
    assert!(poll(&promoted).is_none());
    assert!(
        poll(&promoted).is_some(),
        "moving an address into the cap changes the wire payload"
    );

    promoted.public_candidates[MAX_PUBLIC_CANDIDATES].addr = "8.8.4.4:7841".into();
    assert!(poll(&promoted).is_none());
    assert!(
        poll(&promoted).is_none(),
        "a discarded endpoint cannot change the wire payload"
    );

    let verified = PublicCandidate {
        addr: "9.9.9.9:7841".into(),
    };
    prioritize_mapped_public_candidate(&mut promoted, Some(verified.clone()));
    assert_eq!(promoted.public_candidates.first(), Some(&verified));
}

#[test]
fn candidate_set_publishes_after_two_identical_enumerations() {
    let keypair = DeviceKeypair::generate().unwrap();
    let first = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
    let changed = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();

    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(first),
    )
    .unwrap()
    .is_some());
    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(changed.clone()),
    )
    .unwrap()
    .is_none());
    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(changed.clone()),
    )
    .unwrap()
    .is_some());

    assert_eq!(candidate_publication.last_published, Some(changed));
    assert!(candidate_publication.pending.is_none());
    assert_eq!(mdns.advertisements.len(), 2);
}

#[test]
fn mdns_advertises_listener_port_by_default() {
    let keypair = DeviceKeypair::generate().unwrap();
    let profile = Profile::parse(
        r#"{"device_key_path":"/tmp/fed.key","listen_addr":"0.0.0.0:7841"}"#,
        keypair.public(),
    )
    .unwrap();
    let table = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();

    let published = publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        profile.mdns_advertise,
        keypair.public(),
        &mut mdns,
        || candidate_advertisement_from_listen_addr(profile.listen_addr.as_deref(), || Ok(table)),
    )
    .unwrap();

    assert!(
        published.is_some(),
        "the initial candidate set must publish"
    );
    assert_eq!(mdns.advertisements.len(), 1);
    let advertisement = &mdns.advertisements[0];
    assert_eq!(advertisement.port, 7841, "mDNS must use the profile port");
    assert_eq!(
        advertisement.addresses,
        ["192.168.1.44".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn mdns_registration_and_withdrawal_log_transitions() {
    let log_mark = install_test_logger();
    let keypair = DeviceKeypair::generate().unwrap();
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();

    publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || {
            Ok(set_for_table(fake_interface_table(
                "en0",
                &[("en0", &["192.168.1.44"])],
            )))
        },
    )
    .unwrap();
    publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(CandidateSet::empty()),
    )
    .unwrap();
    publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(CandidateSet::empty()),
    )
    .unwrap();

    let fingerprint = keypair.public().fingerprint();
    let logs = test_log_since(log_mark);
    assert!(logs.iter().any(|line| {
        line.contains("registered local mDNS advertisement")
            && line.contains(&format!("service_name=cortexkit-{fingerprint}"))
            && line.contains("address=7841")
            && line.contains("address_count=1")
    }));
    assert!(logs.iter().any(|line| {
        line.contains("withdrew local mDNS advertisement") && line.contains("reason=no_listen_port")
    }));
}

#[test]
fn mdns_absence_logs_whether_the_port_or_addresses_are_missing() {
    let log_mark = install_test_logger();
    let keypair = DeviceKeypair::generate().unwrap();
    let no_addresses = CandidateSet {
        listen_port: 7841,
        lan_candidates: Vec::new(),
        public_candidates: Vec::new(),
        inventory_lan_addrs: Vec::new(),
    };

    let mut no_port_candidate_publication = CandidatePublicationState::default();
    let mut no_port_mdns = RecordingMdnsPublisher::default();
    publish_changed_local_candidates(
        &mut no_port_candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut no_port_mdns,
        || Ok(CandidateSet::empty()),
    )
    .unwrap();

    let mut no_address_candidate_publication = CandidatePublicationState::default();
    let mut no_address_mdns = RecordingMdnsPublisher::default();
    publish_changed_local_candidates(
        &mut no_address_candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut no_address_mdns,
        || Ok(no_addresses),
    )
    .unwrap();

    let logs = test_log_since(log_mark);
    assert!(logs.iter().any(
        |line| line.contains("did not register local mDNS advertisement")
            && line.contains("reason=no_listen_port")
    ));
    assert!(logs.iter().any(
        |line| line.contains("did not register local mDNS advertisement")
            && line.contains("reason=no_usable_address")
    ));
}

#[test]
fn mdns_opt_out_advertises_nothing() {
    let keypair = DeviceKeypair::generate().unwrap();
    let profile = Profile::parse(
        r#"{"device_key_path":"/tmp/fed.key","listen_addr":"0.0.0.0:7841","mdns_advertise":false}"#,
        keypair.public(),
    )
    .unwrap();
    let table = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();

    let published = publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        profile.mdns_advertise,
        keypair.public(),
        &mut mdns,
        || candidate_advertisement_from_listen_addr(profile.listen_addr.as_deref(), || Ok(table)),
    )
    .unwrap();

    assert!(
        published.is_some(),
        "cloud publication still receives the set"
    );
    assert!(
        mdns.advertisements.is_empty() && mdns.withdrawals == 0,
        "mDNS opt-out must leave no advertised record"
    );
}

#[test]
fn mdns_txt_fingerprint_uses_transport_key_fingerprint() {
    let keypair = DeviceKeypair::generate().unwrap();
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();
    let table = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);

    publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(set_for_table(table)),
    )
    .unwrap();

    assert_eq!(
        mdns.advertisements[0].txt_fingerprint,
        keypair.public().fingerprint(),
        "the TXT identity must share the transport fingerprint helper"
    );
}

#[test]
fn mdns_address_set_change_updates_once_and_unchanged_set_does_not_re_advertise() {
    let keypair = DeviceKeypair::generate().unwrap();
    let first = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
    let second = fake_interface_table("en0", &[("en0", &["192.168.1.45"])]);
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();

    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(set_for_table(first.clone())),
    )
    .unwrap()
    .is_some());
    assert_eq!(mdns.advertisements.len(), 1);

    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(set_for_table(first)),
    )
    .unwrap()
    .is_none());
    assert_eq!(
        mdns.advertisements.len(),
        1,
        "an unchanged address set must not re-advertise"
    );

    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(set_for_table(second.clone())),
    )
    .unwrap()
    .is_none());
    assert_eq!(mdns.advertisements.len(), 1);

    assert!(publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(set_for_table(second)),
    )
    .unwrap()
    .is_some());
    assert_eq!(mdns.advertisements.len(), 2);
    assert_eq!(
        mdns.advertisements[1].addresses,
        ["192.168.1.45".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn mdns_record_never_contains_raw_transport_public_key() {
    let keypair = DeviceKeypair::generate().unwrap();
    let raw_pubkey = keypair.public().to_hex();
    let record = MdnsAdvertisement::from_candidates(
        &set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])])),
        keypair.public(),
    )
    .unwrap();

    assert!(
        !format!("{record:?}").contains(&raw_pubkey),
        "the raw transport pubkey must not appear in an mDNS record"
    );
}

#[test]
fn enumeration_failure_keeps_the_last_mdns_candidate_set() {
    let keypair = DeviceKeypair::generate().unwrap();
    let table = fake_interface_table("en0", &[("en0", &["192.168.1.44"])]);
    let mut candidate_publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();

    publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || Ok(set_for_table(table.clone())),
    )
    .unwrap();
    let failed = publish_changed_local_candidates(
        &mut candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        || {
            Err(CandidateEnumerationError::Other(
                "synthetic enumeration failure".to_string(),
            ))
        },
    );

    assert!(failed.is_err());
    assert_eq!(mdns.advertisements.len(), 1);
    assert_eq!(
        candidate_publication.last_published,
        Some(set_for_table(table))
    );
}

fn exercise_candidate_refresh(
    error: CandidateEnumerationError,
    failures: usize,
) -> (
    PathBuf,
    Arc<Shared>,
    watch::Sender<CandidateSet>,
    watch::Receiver<CandidateSet>,
    CandidatePublicationState,
    RecordingMdnsPublisher,
) {
    exercise_candidate_refresh_with_tag("candidate-refresh-bound", error, failures)
}

fn exercise_candidate_refresh_with_tag(
    tag: &str,
    error: CandidateEnumerationError,
    failures: usize,
) -> (
    PathBuf,
    Arc<Shared>,
    watch::Sender<CandidateSet>,
    watch::Receiver<CandidateSet>,
    CandidatePublicationState,
    RecordingMdnsPublisher,
) {
    let (root, shared, _) = test_runtime(tag);
    let key = shared.keypair.public();
    let published = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
    let mut candidate_publication = CandidatePublicationState {
        mdns_installed: Some(MdnsAdvertisement::from_candidates(&published, key)),
        last_published: Some(published.clone()),
        pending: None,
        enumeration_failures: Default::default(),
        after_wake: false,
    };
    let mut mdns = RecordingMdnsPublisher::default();
    let (updates, receiver) = watch::channel(CandidateSet::empty());
    let mut consecutive_failures = 0;
    for _ in 0..failures {
        refresh_local_candidates_with(
            &shared,
            &mut candidate_publication,
            CandidatePublicationMode::Settle,
            true,
            key,
            &mut mdns,
            &updates,
            &mut consecutive_failures,
            || Err(error.clone()),
        );
    }
    (root, shared, updates, receiver, candidate_publication, mdns)
}

#[test]
fn candidate_enumeration_failures_below_bound_keep_last_set() {
    let (root, shared, _updates, receiver, last_published, mdns) = exercise_candidate_refresh(
        CandidateEnumerationError::Other("no route".to_string()),
        CANDIDATE_ENUMERATION_FAILURE_BOUND - 1,
    );
    assert_eq!(
        last_published.last_published.as_ref().unwrap().listen_port,
        7841
    );
    assert_eq!(receiver.borrow().listen_port, 0);
    assert_eq!(mdns.withdrawals, 0);
    let health = shared.health.snapshot();
    assert_eq!(health["rendezvous"].as_str(), Some("disabled"));
    assert_eq!(health["candidate_publication"].as_str(), Some("healthy"));
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn candidate_enumeration_failure_bound_sets_health_without_withdrawing_candidates() {
    let (root, shared, _updates, receiver, last_published, mdns) = exercise_candidate_refresh(
        CandidateEnumerationError::Other("interface lookup failed".to_string()),
        CANDIDATE_ENUMERATION_FAILURE_BOUND,
    );
    assert_eq!(
        last_published.last_published.as_ref().unwrap().listen_port,
        7841
    );
    assert_eq!(receiver.borrow().listen_port, 0);
    assert!(
        !receiver.has_changed().unwrap(),
        "enumeration errors must not publish a withdrawal"
    );
    assert_eq!(mdns.withdrawals, 0);
    let health = shared.health.snapshot();
    assert_eq!(health["rendezvous"].as_str(), Some("disabled"));
    assert_eq!(
        health["candidate_publication"].as_str(),
        Some("cannot_enumerate")
    );
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn candidate_enumeration_recovery_republishes_and_clears_enumeration_health() {
    let (root, shared, updates, mut receiver, mut last_published, mut mdns) =
        exercise_candidate_refresh(
            CandidateEnumerationError::Other("no route".to_string()),
            CANDIDATE_ENUMERATION_FAILURE_BOUND,
        );
    let key = shared.keypair.public();
    receiver.borrow_and_update();
    let mut consecutive_failures = CANDIDATE_ENUMERATION_FAILURE_BOUND;
    let recovered = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
    refresh_local_candidates_with(
        &shared,
        &mut last_published,
        CandidatePublicationMode::Settle,
        true,
        key,
        &mut mdns,
        &updates,
        &mut consecutive_failures,
        || Ok(recovered.clone()),
    );
    assert!(last_published.pending.is_some());
    assert!(!receiver.has_changed().unwrap());
    refresh_local_candidates_with(
        &shared,
        &mut last_published,
        CandidatePublicationMode::Settle,
        true,
        key,
        &mut mdns,
        &updates,
        &mut consecutive_failures,
        || Ok(recovered.clone()),
    );
    assert_eq!(last_published.last_published, Some(recovered));
    assert!(receiver.has_changed().unwrap());
    assert_eq!(mdns.advertisements.len(), 1);
    assert_eq!(
        mdns.advertisements[0].addresses,
        ["192.168.1.45".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(receiver.borrow().listen_port, 7841);
    let health = shared.health.snapshot();
    assert_eq!(health["rendezvous"].as_str(), Some("disabled"));
    assert_eq!(health["candidate_publication"].as_str(), Some("healthy"));
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn account_key_mismatch_survives_candidate_enumeration_failure_and_recovery() {
    let error = CandidateEnumerationError::Other("no route".to_string());
    let (root, shared, updates, mut receiver, mut last_published, mut mdns) =
        exercise_candidate_refresh_with_tag("candidate-refresh-account-mismatch", error.clone(), 0);
    shared
        .health
        .set_rendezvous(RendezvousHealth::AccountKeyMismatch);
    let keypair = DeviceKeypair::generate().unwrap();
    let mut consecutive_failures = 0;
    for _ in 0..CANDIDATE_ENUMERATION_FAILURE_BOUND {
        refresh_local_candidates_with(
            &shared,
            &mut last_published,
            CandidatePublicationMode::Settle,
            true,
            keypair.public(),
            &mut mdns,
            &updates,
            &mut consecutive_failures,
            || Err(error.clone()),
        );
    }
    let health = shared.health.snapshot();
    assert_eq!(health["rendezvous"].as_str(), Some("account_key_mismatch"));
    assert_eq!(
        health["candidate_publication"].as_str(),
        Some("cannot_enumerate")
    );

    receiver.borrow_and_update();
    let recovered = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
    refresh_local_candidates_with(
        &shared,
        &mut last_published,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        &updates,
        &mut consecutive_failures,
        || Ok(recovered.clone()),
    );
    refresh_local_candidates_with(
        &shared,
        &mut last_published,
        CandidatePublicationMode::Settle,
        true,
        keypair.public(),
        &mut mdns,
        &updates,
        &mut consecutive_failures,
        || Ok(recovered),
    );
    let health = shared.health.snapshot();
    assert_eq!(health["rendezvous"].as_str(), Some("account_key_mismatch"));
    assert_eq!(health["candidate_publication"].as_str(), Some("healthy"));
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn health_snapshot_distinguishes_control_plane_and_candidate_publication() {
    let health = HealthState::default();
    health.set_rendezvous(RendezvousHealth::AccountKeyMismatch);
    health.set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);

    let metrics = health.snapshot();
    assert_eq!(metrics["rendezvous"].as_str(), Some("account_key_mismatch"));
    assert_eq!(
        metrics["candidate_publication"].as_str(),
        Some("cannot_enumerate")
    );
}

#[test]
fn candidate_enumeration_give_up_log_is_distinct_from_failure_warning() {
    let log_mark = install_test_logger();
    let injected_error = "candidate retry log regression";
    let (root, shared, _updates, _receiver, _last_published, _mdns) = exercise_candidate_refresh(
        CandidateEnumerationError::Other(injected_error.into()),
        CANDIDATE_ENUMERATION_FAILURE_BOUND,
    );
    let logs = test_log_since(log_mark);
    assert_eq!(
        logs.iter()
            .filter(
                |line| line.contains("could not enumerate the local interfaces")
                    && line.contains(injected_error)
            )
            .count(),
        1,
        "repeated failures must not repeat the warning"
    );
    assert!(logs
        .iter()
        .any(|line| line.contains("failed too often in a row")));
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn non_route_candidate_enumeration_failures_escalate_without_withdrawing() {
    let (root, shared, _updates, receiver, last_published, mdns) = exercise_candidate_refresh(
        CandidateEnumerationError::Other("permission denied".to_string()),
        CANDIDATE_ENUMERATION_FAILURE_BOUND,
    );
    assert!(last_published
        .last_published
        .is_some_and(|set| set.listen_port == 7841));
    assert_eq!(receiver.borrow().listen_port, 0);
    assert_eq!(mdns.withdrawals, 0);
    let health = shared.health.snapshot();
    assert_eq!(health["rendezvous"].as_str(), Some("disabled"));
    assert_eq!(
        health["candidate_publication"].as_str(),
        Some("cannot_enumerate")
    );
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn tailnet_ula_is_lan_only_and_carrier_nat_needs_tailnet_interface() {
    let table = fake_interface_table(
        "en0",
        &[
            ("en0", &["192.168.1.44", "2606:4700::1", "100.80.1.2"]),
            ("utun7", &["fd7a:115c:a1e0::1234", "100.64.42.73"]),
            ("wan0", &["100.80.1.3"]),
            ("other-v6", &["fd00::1"]),
        ],
    );
    let set = candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();

    assert!(is_lan_advertisable("fd7a:115c:a1e0::1234".parse().unwrap()));
    assert!(!is_global_unicast("fd7a:115c:a1e0::1234".parse().unwrap()));
    assert_eq!(
        lan_addresses(&set.lan_candidates),
        [
            "192.168.1.44:7841",
            "100.64.42.73:7841",
            "[fd00::1]:7841",
            "[fd7a:115c:a1e0::1234]:7841",
        ]
    );
    assert!(!lan_addresses(&set.lan_candidates).contains(&"100.80.1.2:7841"));
    assert!(lan_addresses(&set.lan_candidates).contains(&"100.64.42.73:7841"));
    assert!(!lan_addresses(&set.lan_candidates).contains(&"100.80.1.3:7841"));
    // The old default-route gate excluded this ULA incidentally. It is
    // address-level LAN-advertisable and can be a peer's reachable link.
    assert!(lan_addresses(&set.lan_candidates).contains(&"[fd00::1]:7841"));
    assert_eq!(
        public_addresses(&set.public_candidates),
        ["[2606:4700::1]:7841"]
    );
    assert!(!public_addresses(&set.public_candidates).contains(&"[fd7a:115c:a1e0::1234]:7841"));
    assert!(!public_addresses(&set.public_candidates).contains(&"100.64.42.73:7841"));
    assert!(!public_addresses(&set.public_candidates).contains(&"[fd00::1]:7841"));
}

#[test]
fn carrier_nat_range_is_exact() {
    assert!(is_carrier_grade_nat("100.64.0.0".parse().unwrap()));
    assert!(is_carrier_grade_nat("100.127.255.255".parse().unwrap()));
    assert!(!is_carrier_grade_nat("100.63.255.255".parse().unwrap()));
    assert!(!is_carrier_grade_nat("100.128.0.0".parse().unwrap()));
    assert!(!is_carrier_grade_nat("192.168.1.1".parse().unwrap()));
}

#[test]
fn duplicate_interface_addresses_are_published_once() {
    let table = fake_interface_table(
        "en0",
        &[
            ("en0", &["192.168.1.44"]),
            ("utun7", &["fd7a:115c:a1e0::1234", "192.168.1.44"]),
        ],
    );
    let set = candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();

    assert_eq!(
        lan_addresses(&set.lan_candidates),
        ["192.168.1.44:7841", "[fd7a:115c:a1e0::1234]:7841"]
    );
}

#[test]
fn macos_ipv6_address_flag_parser_reads_authoritative_ifconfig_markers() {
    let parsed = parse_ipv6_address_flags_by_interface(
        "en0: flags=8863<UP,BROADCAST>\n\
\tinet6 2606:4700::591 prefixlen 64 deprecated autoconf secured\n\
\tinet6 2606:4700::140c prefixlen 64 autoconf temporary\n",
    );
    let deprecated = parsed
        .deprecated
        .get("en0")
        .expect("en0 has one deprecated address");
    let temporary = parsed
        .temporary
        .get("en0")
        .expect("en0 has one temporary address");
    assert!(deprecated.contains(&"2606:4700::591".parse().unwrap()));
    assert!(!deprecated.contains(&"2606:4700::140c".parse().unwrap()));
    assert!(temporary.contains(&"2606:4700::140c".parse().unwrap()));
    assert!(!temporary.contains(&"2606:4700::591".parse().unwrap()));
}

#[tokio::test]
async fn enumeration_over_the_cap_sends_only_imported_candidate_limits() {
    let log_mark = install_test_logger();
    let addresses = (1..=MAX_LAN_CANDIDATES + 1)
        .map(|octet| format!("10.0.0.{octet}"))
        .collect::<Vec<_>>();
    let address_refs = addresses.iter().map(String::as_str).collect::<Vec<_>>();
    let table = fake_interface_table("en0", &[("en0", &address_refs)]);
    let set = candidate_advertisement_from_listen_addr(Some("0.0.0.0:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();
    assert_eq!(set.lan_candidates.len(), MAX_LAN_CANDIDATES + 1);

    let mut sink = RecordingSink::default();
    let mut state = SessionState::new();
    let advertised = send_candidate_update(&mut sink, &mut state, &set)
        .await
        .unwrap();
    let Message::Text(text) = sink.sent.pop().expect("candidate update was sent") else {
        panic!("candidate update must be text")
    };
    let ClientMessage::CandidateUpdate(update) = parse_client_message(text.as_bytes()).unwrap()
    else {
        panic!("sent message must be candidate_update")
    };
    assert_eq!(advertised, MAX_LAN_CANDIDATES);
    assert_eq!(update.lan_candidates.len(), MAX_LAN_CANDIDATES);
    assert!(update.public_candidates.len() <= MAX_PUBLIC_CANDIDATES);
    assert!(test_log_since(log_mark).iter().any(|line| {
        line.contains(
            "found_lan_count=17 found_public_count=0 sent_lan_count=16 sent_public_count=0",
        )
    }));
}

#[tokio::test]
async fn truncation_prefers_non_deprecated_and_default_route_public_addresses() {
    let log_mark = install_test_logger();
    let deprecated = (1..=16)
        .map(|host| format!("2606:4700::{host}"))
        .collect::<Vec<_>>();
    let default_addresses = deprecated
        .iter()
        .map(String::as_str)
        .chain(std::iter::once("2606:4700::100"))
        .collect::<Vec<_>>();
    let mut table = fake_interface_table(
        "en0",
        &[
            ("en0", &default_addresses),
            (
                "utun7",
                &[
                    "fd7a:115c:a1e0::1234",
                    "2606:4700::200",
                    "2606:4700::201",
                    "2606:4700::202",
                ],
            ),
        ],
    );
    table.interfaces[0].deprecated_addresses = deprecated
        .iter()
        .map(|address| address.parse().unwrap())
        .collect();
    let set = candidate_advertisement_from_listen_addr(Some("[::]:7841"), || {
        Ok::<_, CandidateEnumerationError>(table)
    })
    .unwrap();
    assert_eq!(set.public_candidates.len(), 20);

    let mut sink = RecordingSink::default();
    let mut state = SessionState::new();
    send_candidate_update(&mut sink, &mut state, &set)
        .await
        .unwrap();
    let Message::Text(text) = sink.sent.pop().expect("candidate update was sent") else {
        panic!("candidate update must be text")
    };
    let ClientMessage::CandidateUpdate(update) = parse_client_message(text.as_bytes()).unwrap()
    else {
        panic!("sent message must be candidate_update")
    };
    let sent = public_addresses(&update.public_candidates);
    let default_route_address = "[2606:4700::100]:7841";
    assert!(sent.contains(&default_route_address));
    for address in [
        "[2606:4700::200]:7841",
        "[2606:4700::201]:7841",
        "[2606:4700::202]:7841",
    ] {
        assert!(
            sent.contains(&address),
            "non-deprecated address was dropped: {address}"
        );
    }
    let sent_deprecated = sent
        .iter()
        .filter(|sent_address| {
            deprecated
                .iter()
                .any(|address| format!("[{address}]:7841") == **sent_address)
        })
        .count();
    assert_eq!(sent_deprecated, MAX_PUBLIC_CANDIDATES - 4);
    assert!(update.public_candidates.len() <= MAX_PUBLIC_CANDIDATES);
    let logs = test_log_since(log_mark);
    assert!(
        logs.iter().any(|line| {
            line.contains(&format!(
                "found_lan_count=1 found_public_count=20 sent_lan_count=1 sent_public_count={}",
                MAX_PUBLIC_CANDIDATES
            ))
        }),
        "truncation log missing from {logs:?}"
    );
}

/// Wraps `ScriptedControlSocket` so a test can read frames while the
/// authenticated session still holds the sink. Pings are answered on the
/// next read so a 6h virtual-time jump cannot trip pong-staleness before
/// the keepalive arm runs.
struct ObservingControlSocket {
    inner: ScriptedControlSocket,
    sent: Arc<std::sync::Mutex<Vec<Message>>>,
    pending_pong: bool,
}

impl ObservingControlSocket {
    fn auto_ponging(barrier: Message) -> (Self, Arc<std::sync::Mutex<Vec<Message>>>) {
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut inner = ScriptedControlSocket::replay(vec![barrier]);
        inner.close_when_drained = false;
        (
            Self {
                inner,
                sent: Arc::clone(&sent),
                pending_pong: false,
            },
            sent,
        )
    }
}

impl Sink<Message> for ObservingControlSocket {
    type Error = Infallible;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        if matches!(&item, Message::Ping(_)) {
            self.pending_pong = true;
        }
        self.sent.lock().unwrap().push(item.clone());
        Pin::new(&mut self.inner).start_send(item)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

impl Stream for ObservingControlSocket {
    type Item = Result<Message, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.pending_pong {
            self.pending_pong = false;
            return Poll::Ready(Some(Ok(Message::Pong(Vec::new().into()))));
        }
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

fn lan_candidate_set(addr: &str) -> CandidateSet {
    CandidateSet {
        listen_port: 7841,
        lan_candidates: vec![LanCandidate {
            addr: addr.to_string(),
        }],
        public_candidates: Vec::new(),
        inventory_lan_addrs: vec![addr.to_string()],
    }
}

#[test]
fn devices_read_lan_addrs_project_the_current_advertisement() {
    let (tx, rx) = watch::channel(CandidateSet::empty());
    assert!(rx.borrow().lan_addrs().is_empty());
    tx.send_replace(lan_candidate_set("192.168.2.3:7841"));
    assert_eq!(rx.borrow().lan_addrs(), vec!["192.168.2.3:7841"]);
    tx.send_replace(lan_candidate_set("[fd00::123]:7841"));
    assert_eq!(rx.borrow().lan_addrs(), vec!["[fd00::123]:7841"]);
}

fn wire_candidate_updates(sent: &[Message]) -> Vec<CandidateUpdate> {
    sent.iter()
        .filter_map(|message| {
            let Message::Text(text) = message else {
                return None;
            };
            match parse_client_message(text.as_bytes()) {
                Ok(ClientMessage::CandidateUpdate(update)) => Some(update),
                _ => None,
            }
        })
        .collect()
}

fn snapshot_candidate_updates(sent: &std::sync::Mutex<Vec<Message>>) -> Vec<CandidateUpdate> {
    wire_candidate_updates(&sent.lock().unwrap())
}

async fn wait_for_wire_candidate_updates(
    sent: &std::sync::Mutex<Vec<Message>>,
    count: usize,
) -> Vec<CandidateUpdate> {
    for _ in 0..10_000 {
        let updates = snapshot_candidate_updates(sent);
        if updates.len() >= count {
            return updates;
        }
        tokio::task::yield_now().await;
    }
    let updates = snapshot_candidate_updates(sent);
    panic!(
        "timed out waiting for {count} candidate_update(s); had {}",
        updates.len()
    );
}

async fn settle_wire_candidate_updates(
    sent: &std::sync::Mutex<Vec<Message>>,
) -> Vec<CandidateUpdate> {
    let mut last = snapshot_candidate_updates(sent).len();
    let mut stable_rounds = 0;
    for _ in 0..256 {
        tokio::task::yield_now().await;
        let now = snapshot_candidate_updates(sent).len();
        if now == last {
            stable_rounds += 1;
            if stable_rounds == 64 {
                break;
            }
        } else {
            last = now;
            stable_rounds = 0;
        }
    }
    snapshot_candidate_updates(sent)
}

async fn advance_authenticated_session(duration: Duration) {
    tokio::time::advance(duration).await;
}

struct CandidateKeepaliveHarness {
    root: PathBuf,
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    candidate_sender: watch::Sender<CandidateSet>,
    sent: Arc<std::sync::Mutex<Vec<Message>>>,
    registry_marker: PublicKey,
    session: tokio::task::JoinHandle<Result<(), ControlError>>,
}

impl CandidateKeepaliveHarness {
    async fn initial_advertisement(&self) -> Vec<CandidateUpdate> {
        wait_for_registry_marker(&self.shared, self.registry_marker).await;
        wait_for_wire_candidate_updates(&self.sent, 1).await
    }
}

fn spawn_candidate_keepalive_session(
    tag: &str,
    initial: CandidateSet,
    account_seed: u8,
) -> CandidateKeepaliveHarness {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [account_seed; 32]);
    let (root, shared, runtime) = test_runtime(tag);
    let (candidate_sender, candidate_updates) = watch::channel(initial);
    let (registry_marker, barrier) =
        registry_barrier_with_marker(&account_key, shared.keypair.public());
    let (socket, sent) = ObservingControlSocket::auto_ponging(barrier);
    let session = tokio::spawn({
        let shared = Arc::clone(&shared);
        let runtime = Arc::clone(&runtime);
        async move {
            let mut socket = socket;
            let mut candidate_updates = candidate_updates;
            let (_relay_handle, mut relay_requests) = crate::rdv_relay::relay_control_channel();
            let (credential, claims, config, challenge) =
                authenticated_session_inputs(&shared, &account_key);
            test_authenticated_control_session(
                &mut socket,
                &shared,
                &runtime,
                &config,
                &credential,
                &claims,
                challenge,
                runtime.begin_control_reconnect(),
                &mut relay_requests,
                &mut candidate_updates,
            )
            .await
        }
    });
    CandidateKeepaliveHarness {
        root,
        shared,
        runtime,
        candidate_sender,
        sent,
        registry_marker,
        session,
    }
}

async fn finish_candidate_keepalive_session(harness: CandidateKeepaliveHarness) {
    let CandidateKeepaliveHarness {
        root,
        shared,
        runtime,
        session,
        ..
    } = harness;
    if session.is_finished() {
        panic!(
            "keepalive must keep the authenticated session connected: {:?}",
            session.await
        );
    }
    shared.shutdown.cancel();
    session.abort();
    let _ = session.await;
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

fn lan_addrs(update: &CandidateUpdate) -> Vec<&str> {
    lan_addresses(&update.lan_candidates)
}

#[tokio::test(start_paused = true)]
async fn unchanged_candidate_set_keepalive_republishes_after_six_hours() {
    let harness = spawn_candidate_keepalive_session(
        "candidate-keepalive-fires",
        lan_candidate_set("192.168.1.10:7841"),
        40,
    );

    let first = harness.initial_advertisement().await;
    assert_eq!(first.len(), 1);
    assert_eq!(lan_addrs(&first[0]), ["192.168.1.10:7841"]);

    advance_authenticated_session(CANDIDATE_KEEPALIVE_INTERVAL).await;
    let _ = wait_for_wire_candidate_updates(&harness.sent, 2).await;
    let after_first = {
        let settled = settle_wire_candidate_updates(&harness.sent).await;
        assert_eq!(
            settled.len(),
            2,
            "keepalive must re-arm itself rather than repeatedly firing"
        );
        settled
    };
    assert_eq!(lan_addrs(&after_first[1]), ["192.168.1.10:7841"]);

    advance_authenticated_session(CANDIDATE_KEEPALIVE_INTERVAL).await;
    let _ = wait_for_wire_candidate_updates(&harness.sent, 3).await;
    let after_second = {
        let settled = settle_wire_candidate_updates(&harness.sent).await;
        assert_eq!(
            settled.len(),
            3,
            "keepalive must fire again 6h after the previous keepalive send"
        );
        settled
    };
    assert_eq!(lan_addrs(&after_second[2]), ["192.168.1.10:7841"]);

    finish_candidate_keepalive_session(harness).await;
}

#[tokio::test(start_paused = true)]
async fn candidate_keepalive_does_not_fire_before_the_interval() {
    let harness = spawn_candidate_keepalive_session(
        "candidate-keepalive-early",
        lan_candidate_set("192.168.1.10:7841"),
        41,
    );

    let first = harness.initial_advertisement().await;
    assert_eq!(first.len(), 1);

    advance_authenticated_session(CANDIDATE_KEEPALIVE_INTERVAL - Duration::from_secs(1)).await;
    let settled = settle_wire_candidate_updates(&harness.sent).await;
    assert_eq!(
        settled.len(),
        1,
        "only the connect-time candidate_update may be on the wire before 6h"
    );

    finish_candidate_keepalive_session(harness).await;
}

#[tokio::test(start_paused = true)]
async fn address_change_resets_candidate_keepalive_clock() {
    let harness = spawn_candidate_keepalive_session(
        "candidate-keepalive-reset",
        lan_candidate_set("192.168.1.10:7841"),
        42,
    );

    let first = harness.initial_advertisement().await;
    assert_eq!(lan_addrs(&first[0]), ["192.168.1.10:7841"]);

    advance_authenticated_session(Duration::from_secs(3 * 60 * 60)).await;
    harness
        .candidate_sender
        .send(lan_candidate_set("192.168.1.20:7841"))
        .unwrap();
    let after_change = wait_for_wire_candidate_updates(&harness.sent, 2).await;
    assert_eq!(lan_addrs(&after_change[1]), ["192.168.1.20:7841"]);

    // Connect+6h is only 3h after the change; keepalive is anchored to the
    // last send, so this instant must not produce a third update.
    advance_authenticated_session(Duration::from_secs(3 * 60 * 60)).await;
    let at_connect_plus_six = settle_wire_candidate_updates(&harness.sent).await;
    assert_eq!(
        at_connect_plus_six.len(),
        2,
        "keepalive must not fire 6h after connect when a change reset the clock"
    );

    advance_authenticated_session(Duration::from_secs(3 * 60 * 60)).await;
    let _ = wait_for_wire_candidate_updates(&harness.sent, 3).await;
    let after_keepalive = {
        let settled = settle_wire_candidate_updates(&harness.sent).await;
        assert_eq!(settled.len(), 3);
        settled
    };
    assert_eq!(lan_addrs(&after_keepalive[2]), ["192.168.1.20:7841"]);

    finish_candidate_keepalive_session(harness).await;
}

#[tokio::test(start_paused = true)]
async fn empty_candidate_set_keepalive_reasserts_withdrawal() {
    let harness =
        spawn_candidate_keepalive_session("candidate-keepalive-empty", CandidateSet::empty(), 43);

    let first = harness.initial_advertisement().await;
    assert!(first[0].lan_candidates.is_empty());
    assert!(first[0].public_candidates.is_empty());

    advance_authenticated_session(CANDIDATE_KEEPALIVE_INTERVAL).await;
    let _ = wait_for_wire_candidate_updates(&harness.sent, 2).await;
    let after_keepalive = {
        let settled = settle_wire_candidate_updates(&harness.sent).await;
        assert_eq!(settled.len(), 2);
        settled
    };
    assert!(
        after_keepalive[1].lan_candidates.is_empty()
            && after_keepalive[1].public_candidates.is_empty(),
        "keepalive must re-send the empty withdrawal rather than skipping"
    );

    finish_candidate_keepalive_session(harness).await;
}

#[test]
fn system_tools_never_inherit_the_launch_nonce() {
    let command = super::child_command("/sbin/ifconfig");
    assert!(
        command
            .get_envs()
            .any(|(key, value)| key == "SUBC_LAUNCH_NONCE" && value.is_none()),
        "the launch nonce must be removed from a spawned system tool's environment"
    );
    assert!(
        command
            .get_envs()
            .any(|(key, value)| key == "SUBC_LAUNCH_NONCE_FD" && value.is_none()),
        "the launch-nonce descriptor variable must be removed from a spawned system tool's environment"
    );
    assert_eq!(command.get_program(), "/sbin/ifconfig");
}
