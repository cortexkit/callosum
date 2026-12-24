//! Second keys of devices in the key book: who gets them, and that the carrier
//! itself takes no record that one signed.
use super::{
    status_vectors_tests::{configure_carrier, grant, stage_record, Client, PAIRED_PEER},
    *,
};
use crate::tap_key::fixture::{public_key, signed, signing_key};
use subc_protocol::FrameType;

const FIRST: u8 = 42;
const TAP: u8 = 0x71;

/// This computer's app has a first key and has replaced its second key once.
fn with_second_keys() -> Fixture {
    let fixture = Fixture::new();
    let store = &fixture.carrier.store;
    let key = crate::approval_public_key::ApprovalKey::parse(&public_key(FIRST)).unwrap();
    store
        .local_approval_key_register(None, key, || 100, || true)
        .unwrap()
        .unwrap();
    for (tap, now) in [(TAP, 200), (TAP + 1, 300)] {
        store
            .local_tap_key_register(&signed(FIRST, tap), || now, || true)
            .unwrap();
    }
    fixture
}

fn row(seed: u8, registered_at_ms: u64) -> Value {
    let key = public_key(seed);
    json!({
        "fingerprint": fingerprint(&key),
        "public_key_b64url": URL_SAFE_NO_PAD.encode(key),
        "registered_at_ms": registered_at_ms,
    })
}

fn sorted(mut rows: Vec<Value>) -> Vec<Value> {
    rows.sort_by_key(|row| row["fingerprint"].as_str().unwrap().to_owned());
    rows
}

fn read() -> Value {
    json!({"method": KEYBOOK_READ, "params": {}})
}

fn set_guard_takes_taps(fixture: &Fixture, takes_taps: bool) {
    fixture.guards.send_modify(|guards| {
        guards.get_mut(ISSUER).unwrap().takes_taps = takes_taps;
    });
}

/// Compare the generated samples with the published ones, or write them to the
/// file that `WRITE_TAP_KEY_BOOK_VECTORS` names.
#[tokio::test]
async fn tap_key_book_vectors_match_production() {
    let fixture = with_second_keys();
    let today = json!({"devices": [row(FIRST, 100)], "computers": [],
        "fleet_id": FLEET, "box_id": SELF});
    let mut ended = row(TAP, 0);
    ended["removed_after"] = json!(300);
    let mut with_taps = today.clone();
    with_taps["tap_devices"] = json!(sorted(vec![ended, row(TAP + 1, 300)]));

    let mut cases = Vec::new();
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut approvals = Client::new(&fixture, "reserved:cingulate").await;
    for takes_taps in [false, true] {
        set_guard_takes_taps(&fixture, takes_taps);
        fixture.approvals_takes_taps.send_replace(takes_taps);
        let expected = if takes_taps { &with_taps } else { &today };
        for (caller, client) in [
            ("a guard", &mut guard),
            ("reserved:cingulate", &mut approvals),
        ] {
            let reply = client.reply(&read(), FrameType::Response).await;
            assert_eq!(&reply, expected, "{caller}, {takes_taps}");
            cases.push(json!({
                "caller": caller,
                "provides_fleet_guard_tap_v1": takes_taps,
                "request": read(),
                "reply": reply,
            }));
        }
    }
    // Agents and Projects never gets the second keys, not even while Approvals does.
    let mut agents = Client::new(&fixture, "reserved:entorhinal").await;
    let reply = agents.reply(&read(), FrameType::Response).await;
    assert_eq!(reply, today);
    let mut other = Client::new(&fixture, "reserved:unknown-module").await;
    let error = other.reply(&read(), FrameType::Error).await;
    assert_eq!(error["code"], "fed_not_authorized");
    cases.push(
        json!({"caller": "another module", "provides_fleet_guard_tap_v1": true,
        "request": read(), "error": error}),
    );
    let mut direct = Client::new(&fixture, "direct").await;
    assert_eq!(
        direct.reply(&read(), FrameType::Error).await["code"],
        "fed_not_authorized"
    );

    // The three things that the vault can have said about the group.
    let mut fleets = Vec::new();
    forget_the_vaults_answer(&fixture);
    set_guard_takes_taps(&fixture, false);
    for (name, answer) in [
        ("the_vault_has_not_answered", None),
        ("no_group", Some(None)),
        ("in_a_group", Some(Some(FLEET.to_owned()))),
    ] {
        if let Some(answer) = answer {
            set_fleet(&fixture, Ok(answer)).await;
        }
        let reply = guard.reply(&read(), FrameType::Response).await;
        fleets.push(json!({"name": name, "request": read(), "reply": reply}));
    }
    assert!(fleets[0]["reply"].get("fleet_id").is_none());
    assert_eq!(fleets[1]["reply"].get("fleet_id"), Some(&Value::Null));
    assert_eq!(fleets[2]["reply"], today);

    let mut fixture = Fixture::new();
    let peer_key = SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes();
    configure_carrier(&mut fixture, OTHER, peer_key, Arc::default());
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut computers = Vec::new();
    for (name, is_paired) in [("paired", true), ("unpaired", false)] {
        if !is_paired {
            let peer = fed_core::identity::PublicKey::try_from_bytes([PAIRED_PEER; 32]).unwrap();
            fixture.carrier.store.roster_delete(peer).unwrap();
        }
        let reply = guard.reply(&read(), FrameType::Response).await;
        let mark = reply["computers"][0].get("paired");
        assert_eq!(mark, is_paired.then_some(&json!(true)));
        computers.push(json!({"name": name, "request": read(), "reply": reply}));
    }

    let generated = json!({"version": 1, "cases": cases, "fleets": fleets, "computers": computers});
    let generated = serde_json::to_string_pretty(&generated).unwrap() + "\n";
    if let Some(output) = std::env::var_os("WRITE_TAP_KEY_BOOK_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/tap-key-v1/key-book.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}

/// The carrier as it is before the vault's first answer.
fn forget_the_vaults_answer(fixture: &Fixture) {
    *fixture.carrier.fence.lock().unwrap() = Fence::default();
    fixture.carrier.current.send_replace(None);
}

async fn set_fleet(fixture: &Fixture, answer: Result<Option<String>, String>) -> bool {
    let carrier = fixture.carrier.clone();
    tokio::task::spawn_blocking(move || carrier.set_fleet(answer))
        .await
        .unwrap()
}

/// A guard takes its shared permissions away on `null`, so the watch must say
/// that only for a vault that answered "no group".
#[tokio::test]
async fn a_key_book_watch_tells_an_unknown_group_from_none() {
    let fixture = with_second_keys();
    forget_the_vaults_answer(&fixture);
    let mut client = Client::new(&fixture, "reserved:test-guard").await;
    let corr = client
        .send(&json!({"method": KEYBOOK_WATCH, "params": {}}))
        .await;
    let first = client.notice(corr).await;
    assert_eq!(first["box_id"], SELF);
    assert!(first.get("fleet_id").is_none(), "{first}");

    // Reads that fail before the first answer leave it unknown. A changed key
    // makes the watch send, and it still doesn't name a group.
    assert!(!set_fleet(&fixture, Err("the vault is away".into())).await);
    let change_keys = |tap: u8| {
        fixture
            .carrier
            .store
            .local_tap_key_register(&signed(FIRST, tap), || 400, || true)
            .unwrap();
    };
    set_guard_takes_taps(&fixture, true);
    let next = client.notice(corr).await;
    assert!(next.get("fleet_id").is_none(), "{next}");

    set_fleet(&fixture, Ok(None)).await;
    let next = client.notice(corr).await;
    assert_eq!(next.get("fleet_id"), Some(&Value::Null));

    // Each change of the group is one notice: no `null` in between.
    for fleet in ["first-fleet", "second-fleet"] {
        set_fleet(&fixture, Ok(Some(fleet.into()))).await;
        assert_eq!(client.notice(corr).await["fleet_id"], fleet);
    }

    assert!(!set_fleet(&fixture, Err("the vault is away".into())).await);
    change_keys(TAP + 2);
    let next = client.notice(corr).await;
    assert_eq!(next["fleet_id"], "second-fleet");
    assert_eq!(next["tap_devices"].as_array().unwrap().len(), 3);

    set_fleet(&fixture, Ok(None)).await;
    assert_eq!(
        client.notice(corr).await.get("fleet_id"),
        Some(&Value::Null)
    );
}

/// The reader of Approvals isn't a guard, and may do nothing else that guards do.
#[tokio::test]
async fn approvals_reads_the_key_book_and_nothing_else_of_the_guards() {
    let fixture = with_second_keys();
    let mut approvals = Client::new(&fixture, "reserved:cingulate").await;
    for method in [REPORT, REVOKE_SIGN, RESYNC] {
        let error = approvals
            .reply(&json!({"method": method, "params": {}}), FrameType::Error)
            .await;
        assert_eq!(error["code"], "fed_not_authorized", "{method}");
    }
}

/// A watch follows the capability, which the catalog can show later than the
/// first request, and each change of the keys.
#[tokio::test]
async fn a_key_book_watch_follows_the_capability_and_the_keys() {
    let watch = json!({"method": KEYBOOK_WATCH, "params": {}});
    for caller in ["reserved:test-guard", "reserved:cingulate"] {
        let fixture = with_second_keys();
        let mut client = Client::new(&fixture, caller).await;
        let corr = client.send(&watch).await;
        let first = client.notice(corr).await;
        assert!(first.get("tap_devices").is_none(), "{caller}");
        set_guard_takes_taps(&fixture, true);
        fixture.approvals_takes_taps.send_replace(true);
        let next = client.notice(corr).await;
        assert_eq!(next["tap_devices"].as_array().unwrap().len(), 2, "{caller}");
        assert_eq!(next["devices"], first["devices"], "{caller}");
        fixture
            .carrier
            .store
            .local_tap_key_register(&signed(FIRST, TAP + 2), || 400, || true)
            .unwrap();
        let next = client.notice(corr).await;
        assert_eq!(next["tap_devices"].as_array().unwrap().len(), 3, "{caller}");
    }
}

/// The carrier can't judge yet which records a second key may sign, so it holds
/// such a record like one of an unknown signer.
#[test]
fn a_record_signed_by_a_second_key_is_held_as_of_an_unknown_signer() {
    let fixture = with_second_keys();
    let record = grant(1, &[SELF], ISSUER);
    let decision = |seed: u8| {
        stage_record(&fixture, &record, &signing_key(seed));
        let mut entries = fixture.bucket.entries.lock().unwrap();
        let (_, entry) = entries.pop_first().unwrap();
        let book = fixture.carrier.book().unwrap();
        let context = Context {
            fleet_id: FLEET,
            machine_id: SELF,
            expected_kinds: PERMISSIONS,
            now_ms: 1_700_000_000_100,
            keys: &book.records(),
            first_apply: false,
        };
        match prefilter(entry.bytes.as_ref().unwrap(), context).0 {
            Decision::Deliver(_) => "deliver",
            Decision::Hold(refusal) => refusal.code(),
            _ => "other",
        }
    };
    assert_eq!(decision(FIRST), "deliver");
    assert_eq!(decision(TAP + 1), "signer_unknown");
}
