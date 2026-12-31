use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(30);
const NAME: &str = "new-private-name";

pub(super) fn request(params: Value) -> Value {
    json!({"method": RENAME, "params": params})
}

pub(super) async fn rename_fixture() -> (PageFixture, TcpListener) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/ws", server.local_addr().unwrap());
    (PageFixture::with_control_url(endpoint).await, server)
}

async fn receive_put(server: &TcpListener, name: &str) -> TcpStream {
    timeout(WAIT, async {
        let (stream, _) = server.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line, "PUT /v1/device/name HTTP/1.1\r\n");
        let mut content_length = None;
        let mut has_bearer = false;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            let header = line.trim_end();
            if header.is_empty() {
                break;
            }
            let (field, value) = header.split_once(": ").unwrap();
            if field.eq_ignore_ascii_case("content-length") {
                content_length = Some(value.parse::<usize>().unwrap());
            } else if field.eq_ignore_ascii_case("authorization") {
                has_bearer = value
                    .strip_prefix("Bearer ")
                    .is_some_and(|token| !token.is_empty());
            }
        }
        assert!(has_bearer);
        let mut bytes = vec![0; content_length.unwrap()];
        reader.read_exact(&mut bytes).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"name": name})
        );
        reader.into_inner()
    })
    .await
    .expect("the account service should receive the rename")
}

async fn reply(mut stream: TcpStream, status: &str) {
    let private = r#"{"error":"private-internal-status","message":"private account text"}"#;
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{private}",
        private.len(),
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

pub(super) async fn account_rename(server: &TcpListener, name: &str, status: Option<&str>) {
    let stream = receive_put(server, name).await;
    if let Some(status) = status {
        reply(stream, status).await;
    }
}

fn effect(seq: u64) -> EffectRef {
    EffectRef {
        incarnation: INC_B.into(),
        seq,
    }
}

pub(super) async fn submit(peer: &ConsentPeer, seq: u64, body: Vec<u8>, mutating: bool) {
    peer.forwarder
        .on_call(
            &peer.session.peer,
            InboundCall {
                on_behalf_of: None,
                origin: None,
                peer_call_origin_v1: false,
                effect: effect(seq),
                module: "callosum".into(),
                surface: fed_core::frame::CallSurface::Management,
                mutating: Some(mutating),
                confirmed_watermark: None,
                peer_mgmt_v1: true,
                authority_snapshot: peer.harness.admission.authority_snapshot(),
                deadline_ms: 30_000,
                framed: false,
                body,
            },
        )
        .await;
}

pub(super) async fn terminal(f: &mut PageFixture) -> OutboundCallFrame {
    timeout(WAIT, f.peer.output.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn phone_management_rename_uses_the_serving_ledger_and_audits_safe_identity() {
    let (mut f, server) = rename_fixture().await;
    let store_path = f.peer.harness.root.join("store.db");
    let caller = f.peer.harness.peer_public;
    let target = f.peer.session.shared.keypair.public().fingerprint();
    let caller_name = "Phone\u{001b}";
    crate::store::device_configuration_cli_write(&store_path, |config| {
        config.devices.retain(|device| device.public_key != caller);
        config.devices.push(crate::store::PairedDevice {
            public_key: caller,
            name: caller_name.into(),
            address: None,
            bind_session: "private-session".into(),
            permission_group: None,
        });
        Ok(())
    })
    .unwrap();
    f.sign_in();
    let valid = request(json!({"name": NAME}));
    submit(&f.peer, 1, valid.to_string().into_bytes(), false).await;
    assert_eq!(
        body(&terminal(&mut f).await)["code"],
        "fed_mutability_stale"
    );
    for (seq, raw) in [
        (2, &br#"{"method":"callosum.phone_rename","params":[]}"#[..]),
        (3, &br#"{"method":"callosum.phone_rename","params":{}}"#[..]),
        (
            4,
            &br#"{"method":"callosum.phone_rename","params":{"name":"Lab","target":"other"}}"#[..],
        ),
        (
            5,
            &br#"{"method":"callosum.phone_rename","params":{"name":"Lab","name":"Other"}}"#[..],
        ),
        (
            6,
            &br#"{"method":"callosum.phone_rename","params":{"name":"invalid|name"}}"#[..],
        ),
        (
            7,
            &br#"{"method":"callosum.phone_rename","params":{"name":"\uD800"}}"#[..],
        ),
    ] {
        submit(&f.peer, seq, raw.to_vec(), true).await;
        assert_eq!(
            body(&terminal(&mut f).await)["code"],
            "fed_bad_request",
            "seq {seq}"
        );
    }
    let dispatch = Arc::clone(&f.peer.dispatch);
    let (mut wire, shutdown, serving) = start_phone_wire(f.peer);
    let (first, ()) = tokio::join!(
        wire.call_at(8, true, valid.clone(), CallFrameKind::Response),
        account_rename(&server, NAME, Some("200 OK"))
    );
    assert_eq!(exchange_reply(&first), json!({}));
    assert_eq!(
        wire.call_at(8, true, valid.clone(), CallFrameKind::Response)
            .await,
        first
    );
    assert_eq!(
        exchange_reply(&wire.call_at(6, true, valid, CallFrameKind::Error).await)["code"],
        "fed_bad_request"
    );
    assert!(
        timeout(Duration::from_millis(50), server.accept())
            .await
            .is_err(),
        "a refused or replayed effect made a PUT"
    );

    let rows = crate::store::audit_cli_rows(&store_path).unwrap();
    for (seq, outcome) in [(6, "fed_bad_request"), (8, "response")] {
        let rows: Vec<_> = rows
            .iter()
            .filter(|row| row.seq == seq && matches!(row.decision.as_str(), "allowed" | "settled"))
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(rows
            .iter()
            .all(|row| row.peer_fingerprint == caller.fingerprint() && row.tool == RENAME));
        let allowed = rows.iter().find(|row| row.decision == "allowed").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(allowed.detail.as_deref().unwrap()).unwrap(),
            json!({
                "caller_name": fed_core::pairing::display_safe(caller_name),
                "targets": [target],
            })
        );
        let settled = rows.iter().find(|row| row.decision == "settled").unwrap();
        assert_eq!(settled.outcome.as_deref(), Some(outcome));
    }
    assert_eq!(dispatch.dispatched_calls(), 0);
    shutdown.cancel();
    timeout(WAIT, serving).await.unwrap().unwrap();
    wire.harness.cleanup();
}

#[tokio::test]
async fn phone_management_rename_classifies_the_actual_http_attempt() {
    let (mut f, server) = rename_fixture().await;
    f.sign_in();
    let valid = request(json!({"name": NAME}));
    for (i, (status, code)) in [
        (Some("400 Bad Request"), "not_available"),
        (Some("401 Unauthorized"), "not_available"),
        (Some("404 Not Found"), "not_available"),
        (Some("204 No Content"), "fed_dispatch_ambiguous"),
        (Some("403 Forbidden"), "fed_dispatch_ambiguous"),
        (Some("429 Too Many Requests"), "fed_dispatch_ambiguous"),
        (Some("500 Internal Server Error"), "fed_dispatch_ambiguous"),
        (None, "fed_dispatch_ambiguous"),
    ]
    .into_iter()
    .enumerate()
    {
        let seq = i as u64 + 1;
        let (frame, ()) = tokio::join!(
            f.peer.call(seq, valid.clone()),
            account_rename(&server, NAME, status)
        );
        let result = body(&frame);
        assert_eq!(result["code"], code, "{status:?}: {result}");
        assert!(!result.to_string().contains("private"), "{result}");
        let duplicate = f.peer.call(seq, valid.clone()).await;
        if code == "not_available" {
            assert_eq!(duplicate.body, frame.body);
        } else {
            assert_eq!(body(&duplicate)["code"], "fed_seq_fenced");
        }
    }
    drop(server);
    assert_eq!(
        body(&f.peer.call(9, valid).await)["code"],
        "not_available",
        "no TCP connection was made for this attempt"
    );
    let rows = crate::store::audit_cli_rows(&f.peer.harness.root.join("store.db")).unwrap();
    for seq in 4..=8 {
        assert!(!rows
            .iter()
            .any(|row| row.seq == seq && row.decision == "settled"));
        let allowed = rows
            .iter()
            .find(|row| row.seq == seq && row.decision == "allowed")
            .unwrap();
        assert_eq!(allowed.outcome.as_deref(), Some("fed_dispatch_ambiguous"));
        assert_eq!(
            serde_json::from_str::<Value>(allowed.detail.as_deref().unwrap()).unwrap()["targets"],
            json!([f.peer.session.shared.keypair.public().fingerprint()])
        );
    }
    f.peer.cleanup();
}

#[tokio::test]
async fn phone_management_rename_obeys_the_promotion_boundary() {
    use crate::store::{FaultPoint, LedgerAnswer};

    let (mut f, server) = rename_fixture().await;
    let valid = request(json!({"name": NAME}));
    let wire = valid.to_string().into_bytes();
    f.sign_in();
    let forwarder = Arc::downgrade(&f.peer.forwarder);
    f.peer.harness.store.fault_hooks().arm_callback(
        FaultPoint::AfterAdmittedFsyncBeforeDispatch,
        move || {
            forwarder.upgrade().unwrap().on_cancel(&effect(1));
        },
    );
    submit(&f.peer, 1, wire.clone(), true).await;
    assert_eq!(body(&terminal(&mut f).await)["code"], "fed_cancelled");
    let store = &f.peer.harness.store;
    let fp = &f.peer.harness.peer_fp;
    // The answer to the cancel goes out before the outcome is written.
    timeout(WAIT, async {
        while store.ledger_lookup(fp, &effect(1)).unwrap() != LedgerAnswer::NotDispatched {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the cancelled rename should be settled as never sent");
    assert!(timeout(Duration::from_millis(50), server.accept())
        .await
        .is_err());

    let proof = Arc::clone(&f.peer.session.release_build);
    f.peer.harness.store.fault_hooks().arm_callback(
        FaultPoint::AfterAdmittedFsyncBeforeDispatch,
        move || {
            // The session's release-build proof can end without changing the paired row.
            proof.store(false, Ordering::Release);
        },
    );
    submit(&f.peer, 2, wire, true).await;
    let stream = receive_put(&server, NAME).await;
    assert_eq!(
        body(&f.peer.call(2, request(json!([]))).await)["code"],
        "fed_seq_fenced"
    );
    f.peer.forwarder.shutdown();
    assert_eq!(body(&terminal(&mut f).await)["code"], "fed_session_closed");
    reply(stream, "200 OK").await;
    timeout(WAIT, async {
        loop {
            if let LedgerAnswer::Recorded { kind, body, binary } = f
                .peer
                .harness
                .store
                .ledger_lookup(&f.peer.harness.peer_fp, &effect(2))
                .unwrap()
            {
                assert_eq!(
                    (kind.as_str(), body.as_slice(), binary),
                    ("response", &b"{}"[..], false)
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the admitted rename should settle after session shutdown");
    assert!(
        timeout(Duration::from_millis(50), f.peer.output.recv())
            .await
            .is_err(),
        "sent a second terminal"
    );
    f.peer.cleanup();
}

#[tokio::test]
async fn phone_management_rename_checks_current_pairing_and_production_after_admission() {
    use crate::store::FaultPoint;

    let (mut f, server) = rename_fixture().await;
    f.sign_in();
    let db = db(&f.peer);
    let peer = f.peer.harness.peer_public.to_hex();
    let valid = request(json!({"name": NAME}));
    let change_pairing =
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1";
    let clear_production = "UPDATE roster SET build_class = NULL WHERE peer_pubkey_hex = ?1";
    for (seq, sql, params, code, restore) in [
        (
            1,
            change_pairing,
            json!([]),
            "fed_bad_request",
            "UPDATE roster SET ceremony_counter = ceremony_counter - 1 WHERE peer_pubkey_hex = ?1",
        ),
        (
            2,
            change_pairing,
            json!({"name": NAME}),
            "pairing_changed",
            "UPDATE roster SET ceremony_counter = ceremony_counter - 1 WHERE peer_pubkey_hex = ?1",
        ),
        (
            3,
            clear_production,
            json!({"name": NAME}),
            "not_available",
            "UPDATE roster SET build_class = 'production' WHERE peer_pubkey_hex = ?1",
        ),
        (
            4,
            "INSERT INTO trust_restore_unconfirmed VALUES (?1, 0)",
            json!({"name": NAME}),
            "not_available",
            "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
        ),
    ] {
        let path = f.peer.harness.root.join("store.db");
        let key = peer.clone();
        f.peer.harness.store.fault_hooks().arm_callback(
            FaultPoint::AfterAdmittedFsyncBeforeDispatch,
            move || {
                rusqlite::Connection::open(path)
                    .unwrap()
                    .execute(sql, [key])
                    .unwrap();
            },
        );
        assert_eq!(body(&f.peer.call(seq, request(params)).await)["code"], code);
        db.execute(restore, [&peer]).unwrap();
    }
    let (renamed, ()) = tokio::join!(
        f.peer.call(5, valid),
        account_rename(&server, NAME, Some("200 OK"))
    );
    assert_eq!(renamed.kind, "response");
    assert_eq!(body(&renamed), json!({}));
    f.peer.cleanup();
}
