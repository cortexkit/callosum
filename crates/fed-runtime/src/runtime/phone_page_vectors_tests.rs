use std::{fs, io::Write, path::PathBuf};

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::frame::CallFrameKind;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use phone_introduction_tests::IntroductionFixture;
use phone_leave_tests::{admit_replacement, pair_phone_again, register_transport};
use phone_unpair_tests::{request as unpair, save_device};

const SERVED_AT_MS: i64 = 1_790_000_000_000;
const COMPUTER_INCARNATION: &str = "00000000-0000-4000-8000-000000000022";
const WAIT: Duration = Duration::from_secs(30);

fn keypair(seed: u8) -> DeviceKeypair {
    let mut secret = [seed; 65];
    secret[0] = 1;
    DeviceKeypair::from_secret_bytes(&secret).unwrap()
}

async fn fixed_harness() -> Harness {
    let features = &[
        FEATURE_MGMT_V1,
        fed_core::session::FEATURE_SUBSCRIBE_V1,
        FEATURE_EFFECTS_V1,
    ];
    let hello = params("phone", INC_B, features, 60_000);
    Harness::new_with_identities(
        &features[..2],
        false,
        PhoneHello::Params(hello),
        Some((keypair(21), COMPUTER_INCARNATION)),
        Some(keypair(22)),
    )
    .await
}

async fn fixture() -> PageFixture {
    let f = PageFixture::with_harness(
        fixed_harness().await,
        "ws://127.0.0.1:1/v1/ws".into(),
        ConsumerDispatchShared::disconnected(),
    );
    save_device(&f.peer, f.peer.harness.peer_public, "Pocket phone");
    f
}

fn case(id: &str, steps: impl IntoIterator<Item = Value>) -> Value {
    json!({"id": id, "steps": steps.into_iter().collect::<Vec<_>>()})
}

fn step(method: &str, params: Value, effect: Option<&EffectRef>, outcome: Value) -> Value {
    let mut entry = json!({
        "request": {"module": "callosum", "method": method, "params": params},
        "outcome": outcome,
    });
    if let Some(effect) = effect {
        entry["request"]["effect"] = json!({"incarnation": effect.incarnation, "seq": effect.seq});
    }
    entry
}

fn mutation(request: &Value, response: &OutboundCallFrame, error: Option<&str>) -> Value {
    let body = body(response);
    let outcome = if let Some(code) = error {
        assert_eq!(
            (response.kind, body["code"].as_str()),
            ("error", Some(code)),
            "{body}"
        );
        json!({"error": body})
    } else {
        assert_eq!(response.kind, "response", "{body}");
        assert_eq!(body, json!({}));
        json!({"reply": body})
    };
    step(
        request["method"].as_str().unwrap(),
        request["params"].clone(),
        Some(&response.effect),
        outcome,
    )
}

async fn call(f: &mut PageFixture, request: &Value, error: Option<&str>) -> Value {
    f.seq += 1;
    let response = f.peer.call(f.seq, request.clone()).await;
    assert_eq!(response.effect.seq, f.seq);
    mutation(request, &response, error)
}

fn page_step(method: &str, mut snapshot: Value) -> Value {
    assert!(snapshot["served_at_ms"].as_i64().unwrap() > 0);
    snapshot["served_at_ms"] = json!(SERVED_AT_MS);
    let outcome = if method == WATCH {
        json!({"notice": snapshot})
    } else {
        json!({"reply": snapshot})
    };
    step(method, json!({}), None, outcome)
}

async fn pages() -> [Value; 3] {
    let mut f = fixture().await;
    let own = f.peer.session.shared.keypair.public();
    let store = f.peer.harness.store.clone();
    let desk = keypair(23).public();
    let counter = add_device_with_key(&f.peer, desk, DeviceClass::Computer);
    save_device(&f.peer, desk, "Maple desk");
    let health = &f.peer.session.shared.health;
    let seen = health.last_seen_for_pairing(desk, Some(counter));
    seen.store(
        u64::try_from(SERVED_AT_MS - 2_000).unwrap(),
        Ordering::Relaxed,
    );
    health.set_established_for_pairing(
        desk,
        "Maple desk",
        CarrierKind::Tcp,
        true,
        (Some(counter), seen, None, None),
    );

    let no_main = f.read().await;
    assert!(no_main["main"].is_null());
    let own_fp = own.fingerprint();
    store.hub_set(Some(&own_fp), &own_fp, None).unwrap();
    let own_main = f.read().await;
    assert_eq!(own_main["main"], own_main["computer"]);
    store
        .hub_set(Some(&desk.fingerprint()), &own_fp, None)
        .unwrap();
    let peer_main = f.read().await;
    assert_eq!(
        peer_main["main"],
        json!({"fingerprint": desk.fingerprint(), "name": "Maple desk"})
    );
    assert_eq!(row(&peer_main, desk).unwrap()["connected"], true);

    subscribe_page(&f.peer, 1, WATCH, b"{}").await;
    page_watch_opened(&mut f.peer, 1).await;
    let watch = page_step(WATCH, page_watch_notice(&mut f.peer, 1).await);
    let read = page_step(READ, peer_main);
    assert_eq!(watch["outcome"]["notice"], read["outcome"]["reply"]);
    f.peer.session.subscriptions.on_unsubscribe(1).await;
    f.peer.cleanup();
    [
        case("no-main-computer", [page_step(READ, no_main)]),
        case("this-computer-is-main", [page_step(READ, own_main)]),
        case("peer-is-main-read-and-watch", [read, watch]),
    ]
}

async fn refused_peer() -> Value {
    let mut peer = phone_with_harness(
        fixed_harness().await,
        Some(DeviceClass::Computer),
        true,
        None,
        true,
    );
    let response = peer.call(1, read_request(json!({}))).await;
    let error = body(&response);
    assert_eq!(
        (response.kind, error["code"].as_str()),
        ("error", Some("fed_not_exposed"))
    );
    peer.cleanup();
    let mut sample = case(
        "computer-even-with-explicit-profile",
        [step(READ, json!({}), None, json!({"error": error}))],
    );
    sample["caller"] = json!("computer");
    sample
}

async fn renames() -> [Value; 3] {
    let (mut f, server) = phone_rename_tests::rename_fixture().await;
    let name = "Willow workshop";
    let request = phone_rename_tests::request(json!({"name": name}));
    let signed_out = call(&mut f, &request, Some("not_available")).await;
    f.sign_in();
    let (success, ()) = tokio::join!(
        call(&mut f, &request, None),
        phone_rename_tests::account_rename(&server, name, Some("200 OK")),
    );
    let (uncertain, ()) = tokio::join!(
        call(&mut f, &request, Some("fed_dispatch_ambiguous")),
        phone_rename_tests::account_rename(&server, name, None),
    );
    f.peer.cleanup();
    [
        case("rename-signed-out", [signed_out]),
        case("rename-accepted-by-account-service", [success]),
        case("rename-lost-account-service-response", [uncertain]),
    ]
}

async fn introductions() -> Value {
    let mut f = IntroductionFixture::with_computers(
        false,
        [24, 25].map(|seed| keypair(seed).public()),
        fixed_harness().await,
    )
    .await;
    f.report(0).await;
    let before = f.page.read().await;
    assert_eq!(before["missing_links"][0]["can"]["introduce"], "yes");
    let request = f.request();
    let seq = f.page.seq + 1;
    let corr = f.start(seq).await;
    let duplicate = f.page.peer.call(seq, request.clone()).await;
    let mut fenced = mutation(&request, &duplicate, Some("fed_seq_fenced"));
    fenced["delivery"] = json!("duplicate_wire_request_while_pending");
    assert_eq!(f.history_len(), 0);
    let response = f.yes(corr).await;
    assert_eq!(response.effect, duplicate.effect);
    let mut confirmed = mutation(&request, &response, None);
    confirmed["while_pending"] = json!([fenced]);
    assert_eq!(f.history_len(), 1);
    f.stop().await;
    case(
        "introduction-confirmed-with-duplicate-in-flight",
        [page_step(READ, before), confirmed],
    )
}

fn allow_approval(peer: &ConsentPeer, target: PublicKey, generation: u64) {
    db(peer)
        .execute(
            "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app, computer)
             VALUES (?1, ?2, 0, 0, 1)",
            rusqlite::params![target.to_hex(), i64::try_from(generation).unwrap()],
        )
        .unwrap();
}

fn sign_unpair(
    peer: &ConsentPeer,
    page: &Value,
    target: PublicKey,
    signer: &SigningKey,
    issued_at_ms: i64,
) -> (Value, String) {
    let phone = peer.harness.peer_public;
    let computer = peer.session.shared.keypair.public();
    assert_eq!(page["phone"], phone.fingerprint());
    assert_eq!(page["computer"]["fingerprint"], computer.fingerprint());
    let mut request = unpair(page, target);
    let bytes = crate::store::phone_unpair_approval_statement(
        computer,
        phone,
        row(page, phone).unwrap()["pairing_id"].as_str().unwrap(),
        target,
        request["params"]["pairing_id"].as_str().unwrap(),
        issued_at_ms,
    )
    .unwrap();
    let signature: Signature = signer.sign(&bytes);
    request["params"]["approval"] = json!({
        "issued_at_ms": issued_at_ms,
        "signature_b64url": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
    });
    (request, String::from_utf8(bytes).unwrap())
}

async fn signed_unpair() -> [Value; 3] {
    let mut f = fixture().await;
    let target = keypair(26).public();
    let generation = add_device_with_key(&f.peer, target, DeviceClass::Computer);
    save_device(&f.peer, target, "Birch desk");
    let signer = SigningKey::from_slice(&[31; 32]).unwrap();
    let public = signer.verifying_key().to_encoded_point(false);
    f.register_key(public.as_bytes());

    let before = f.read().await;
    assert_eq!(row(&before, target).unwrap()["can"]["unpair"], "yes");
    let unsigned = unpair(&before, target);
    allow_approval(&f.peer, target, generation);
    let refused = call(&mut f, &unsigned, Some("approval_required")).await;
    let path = f.peer.harness.root.join("store.db");
    let config_has_target = || {
        crate::store::device_configuration_cli_read(&path)
            .unwrap()
            .devices
            .iter()
            .any(|device| device.public_key == target)
    };
    assert!(f.peer.harness.store.roster_entry(target).unwrap().is_some());
    assert!(config_has_target());
    let checked = f.read().await;
    assert_eq!(row(&checked, target).unwrap()["can"]["unpair"], "check");

    let mut malformed = unsigned.clone();
    malformed["params"]["approval"] = Value::Null;
    let bad_request = call(&mut f, &malformed, Some("fed_bad_request")).await;
    let mut invalid = unsigned;
    invalid["params"]["approval"] = json!({
        "issued_at_ms": checked["served_at_ms"], "signature_b64url": "not+base64url",
    });
    let mut bad_proof = call(&mut f, &invalid, Some("approval_invalid")).await;
    bad_proof["request"]["params"]["approval"]["issued_at_ms"] = json!(SERVED_AT_MS);

    let live_time = checked["served_at_ms"].as_i64().unwrap();
    let (live, live_statement) = sign_unpair(&f.peer, &checked, target, &signer, live_time);
    let mut completed = call(&mut f, &live, None).await;
    assert!(f.peer.harness.store.roster_entry(target).unwrap().is_none());
    assert!(!config_has_target());

    // Keep the pairing bindings from the request that retired the device. Only
    // the wall time and signature over it change for the published example.
    let (fixed, fixed_statement) = sign_unpair(&f.peer, &checked, target, &signer, SERVED_AT_MS);
    let mut live = live;
    for field in ["issued_at_ms", "signature_b64url"] {
        live["params"]["approval"][field] = fixed["params"]["approval"][field].clone();
    }
    assert_eq!(live, fixed);
    let mut live_statement: Value = serde_json::from_str(&live_statement).unwrap();
    live_statement["issued_at_ms"] = json!(SERVED_AT_MS);
    assert_eq!(
        live_statement,
        serde_json::from_str::<Value>(&fixed_statement).unwrap()
    );
    let signature = URL_SAFE_NO_PAD
        .decode(
            fixed["params"]["approval"]["signature_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let verification_key =
        crate::approval_public_key::ApprovalKey::parse(public.as_bytes()).unwrap();
    assert!(verification_key.verifies(fixed_statement.as_bytes(), &signature));
    completed["request"]["params"] = fixed["params"].clone();
    completed["approval_statement_utf8"] = json!(fixed_statement);
    completed["approval_public_key_b64url"] = json!(URL_SAFE_NO_PAD.encode(public.as_bytes()));
    assert_ne!(refused["request"]["effect"], completed["request"]["effect"]);
    f.peer.cleanup();
    [
        case("unpair-approval-malformed", [bad_request]),
        case("unpair-approval-bad-base64url", [bad_proof]),
        case(
            "unpair-yes-to-check-and-new-signed-effect",
            [
                page_step(READ, before),
                refused,
                page_step(READ, checked),
                completed,
            ],
        ),
    ]
}

async fn missing_key_and_lost_reply() -> [Value; 2] {
    let mut f = fixture().await;
    let approver = keypair(27).public();
    let ordinary = keypair(28).public();
    let generation = add_device_with_key(&f.peer, approver, DeviceClass::Computer);
    allow_approval(&f.peer, approver, generation);
    add_device_with_key(&f.peer, ordinary, DeviceClass::Sim);
    save_device(&f.peer, approver, "Cedar desk");
    save_device(&f.peer, ordinary, "Sample simulator");
    let before = f.read().await;
    assert_eq!(
        row(&before, approver).unwrap()["can"]["unpair"],
        "unavailable"
    );
    assert_eq!(row(&before, ordinary).unwrap()["can"]["unpair"], "yes");
    let no_key = call(&mut f, &unpair(&before, approver), Some("approval_invalid")).await;
    let request = unpair(&before, ordinary);
    let seq = f.seq + 1;

    let (mut wire, shutdown, serving) = start_phone_wire(f.peer);
    // Discard the real terminal at the wire recorder. The phone transcript
    // must not expose the body that was lost or infer it from the next page.
    drop(
        wire.call_at(seq, true, request.clone(), CallFrameKind::Response)
            .await,
    );
    let lost = step(
        UNPAIR,
        request["params"].clone(),
        Some(&EffectRef {
            incarnation: INC_B.into(),
            seq,
        }),
        json!({"terminal": "lost", "result": "unknown"}),
    );
    let readback = exchange_reply(
        &wire
            .call_at(
                seq + 1,
                false,
                read_request(json!({})),
                CallFrameKind::Response,
            )
            .await,
    );
    assert!(row(&readback, ordinary).is_none());
    assert!(row(&readback, approver).is_some());
    shutdown.cancel();
    timeout(WAIT, serving).await.unwrap().unwrap();
    wire.harness.cleanup();
    [
        case("unpair-approval-key-not-registered", [no_key]),
        case(
            "unpair-lost-reply-readback-only",
            [page_step(READ, before), lost, page_step(READ, readback)],
        ),
    ]
}

async fn leave_and_pair_again() -> Value {
    let mut f = fixture().await;
    let phone = f.peer.harness.peer_public;
    let old = f.read().await;
    let request =
        json!({"method": LEAVE, "params": {"pairing_id": row(&old, phone).unwrap()["pairing_id"]}});
    let _old_transport = register_transport(&f.peer, f.peer.harness.handle.clone());
    let left = call(&mut f, &request, None).await;
    let store = f.peer.harness.store.clone();
    assert!(store.roster_entry(phone).unwrap().is_none());

    let counter = pair_phone_again(&f.peer);
    let replacement = admit_replacement(&mut f.peer, counter).await;
    let _new_transport = register_transport(&f.peer, replacement);
    let new = f.read().await;
    assert_ne!(
        row(&new, phone).unwrap()["pairing_id"],
        request["params"]["pairing_id"]
    );
    let stale = call(&mut f, &request, Some("pairing_changed")).await;
    assert_eq!(
        store.roster_ceremony_counter(phone).unwrap(),
        Some(i64::try_from(counter).unwrap())
    );
    f.peer.cleanup();
    case(
        "leave-then-old-pairing-id-on-new-pairing",
        [page_step(READ, old), left, page_step(READ, new), stale],
    )
}

async fn collect_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    cases.extend(pages().await);
    cases.push(refused_peer().await);
    cases.extend(renames().await);
    cases.push(introductions().await);
    cases.extend(signed_unpair().await);
    cases.extend(missing_key_and_lost_reply().await);
    cases.push(leave_and_pair_again().await);
    cases
}

async fn vector_bytes() -> String {
    let cases = collect_cases().await;
    serde_json::to_string_pretty(&json!({"cases": cases})).unwrap() + "\n"
}

#[tokio::test]
#[ignore = "writes a new vector file at COMPUTER_PAGE_VECTOR_OUTPUT"]
async fn generate_computer_page_vectors() {
    let output = PathBuf::from(
        std::env::var_os("COMPUTER_PAGE_VECTOR_OUTPUT").expect("set COMPUTER_PAGE_VECTOR_OUTPUT"),
    );
    let bytes = vector_bytes().await;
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
async fn computer_page_vectors_match_production() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/computer-page-v1/vectors.json");
    let published = fs::read_to_string(path).unwrap();
    let mut expected = published.split_inclusive('\n');
    let actual = vector_bytes().await;
    for (index, line) in actual.split_inclusive('\n').enumerate() {
        assert_eq!(Some(line), expected.next(), "vector line {}", index + 1);
    }
    assert_eq!(expected.next(), None, "extra content in published vectors");
}
