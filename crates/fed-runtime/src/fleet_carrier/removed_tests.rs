//! The key book and the signing queue of a computer that was removed from its account.

use super::{
    deny_tests::{deny, queue},
    lanes_tests::{id, until},
    status_vectors_tests::{configure_carrier, revoke, Client, PAYLOAD},
    tap_devices_tests::{forget_the_vaults_answer, set_fleet, with_second_keys},
    *,
};
use crate::subc::LocalManagementCall;
use cortexkit_fleet_records::Computers;
use subc_protocol::FrameType;
use tokio::time::Instant;

const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER_ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB1";

fn remove(fixture: &Fixture) {
    let store = &fixture.carrier.store;
    store.record_removed_computer(HOME, 1).unwrap();
}

fn sign_in(fixture: &Fixture, account: &str) {
    let store = &fixture.carrier.store;
    store
        .set_sign_in_fields(&[("account_id", json!(account))])
        .unwrap();
}

fn read() -> Value {
    json!({"method": KEYBOOK_READ, "params": {}})
}

/// Compare each version's production samples, or write the requested version.
#[tokio::test]
async fn key_book_removed_vectors_match_production() {
    const BEFORE: &str = "11111111111111111111111111111111";
    const BACK: &str = "22222222222222222222222222222222";
    let mut fixture = with_second_keys();
    let peer_key = SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes();
    configure_carrier(&mut fixture, OTHER, peer_key, Arc::default());
    let store = &fixture.carrier.store;
    store.set_shared_membership_for_test(BEFORE).unwrap();
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut cases = Vec::new();
    for name in ["before_the_removal", "removed", "back_in_the_account"] {
        match name {
            "removed" => remove(&fixture),
            "back_in_the_account" => {
                store.set_shared_membership_for_test(BACK).unwrap();
                sign_in(&fixture, HOME);
            }
            _ => {}
        }
        let reply = guard.reply(&read(), FrameType::Response).await;
        cases.push(json!({"name": name, "request": read(), "reply": reply}));
    }
    let before = &cases[0]["reply"];
    assert_eq!(before["fleet_id"], FLEET);
    assert_eq!(before["membership"], BEFORE);
    for rows in ["devices", "computers"] {
        assert!(!before[rows].as_array().unwrap().is_empty(), "{rows}");
    }
    let mut outside = before.clone();
    outside["fleet_id"] = Value::Null;
    outside.as_object_mut().unwrap().remove("membership");
    assert_eq!(cases[1]["reply"], outside, "everything else stays");
    let mut back = before.clone();
    back["membership"] = json!(BACK);
    assert_eq!(cases[2]["reply"], back);

    for (version, folder, env) in [
        (1, "key-book-removed-v1", "WRITE_KEY_BOOK_REMOVED_VECTORS"),
        (
            2,
            "key-book-removed-v2",
            "WRITE_KEY_BOOK_REMOVED_V2_VECTORS",
        ),
    ] {
        let mut cases = cases.clone();
        if version == 1 {
            for case in &mut cases {
                case["reply"].as_object_mut().unwrap().remove("membership");
            }
        }
        let generated = json!({"version": version, "caller": "a guard", "cases": cases});
        let generated = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        if let Some(output) = std::env::var_os(env) {
            std::fs::write(output, generated).unwrap();
            return;
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../test-vectors/{folder}/cases.json"));
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            generated,
            "{folder}"
        );
    }
}

#[tokio::test]
async fn a_key_book_watch_tells_a_removal_and_its_end_once_each() {
    let fixture = with_second_keys();
    let mut client = Client::new(&fixture, "reserved:test-guard").await;
    let corr = client
        .send(&json!({"method": KEYBOOK_WATCH, "params": {}}))
        .await;
    let before = client.notice(corr).await;
    assert_eq!(before["fleet_id"], FLEET);
    assert_eq!(before["membership"].as_str().unwrap().len(), 32);
    let mut outside = before.clone();
    outside["fleet_id"] = Value::Null;
    outside.as_object_mut().unwrap().remove("membership");

    remove(&fixture);
    assert_eq!(client.notice(corr).await, outside);
    // None of these ends it, so the next notice is that of the way back.
    sign_in(&fixture, OTHER_ACCOUNT);
    remove(&fixture);
    assert!(set_fleet(&fixture, Ok(Some(FLEET.into()))).await);
    fixture.carrier.signal();
    let reply = client.reply(&read(), FrameType::Response).await;
    assert_eq!(reply, outside);
    sign_in(&fixture, HOME);
    let back = client.notice(corr).await;
    assert_eq!(back["membership"].as_str().unwrap().len(), 32);
    assert_ne!(back["membership"], before["membership"]);
    let mut expected = before;
    expected["membership"] = back["membership"].clone();
    assert_eq!(back, expected);

    remove(&fixture);
    assert_eq!(client.notice(corr).await, outside);
    // The vault names no group, and then another one.
    set_fleet(&fixture, Ok(None)).await;
    let reply = client.reply(&read(), FrameType::Response).await;
    assert_eq!(reply, outside);
    // Time for the watch to repeat the unchanged book, which it must not.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    set_fleet(&fixture, Ok(Some("another-fleet".into()))).await;
    assert_eq!(client.notice(corr).await["fleet_id"], "another-fleet");
}

/// A guard ends its shared permissions on `null` and keeps them while the
/// member is missing, so a removed computer mustn't wait for the vault.
#[tokio::test]
async fn a_removed_computer_is_in_no_group_before_the_vault_answers_after_a_restart() {
    let fixture = Fixture::new();
    remove(&fixture);
    let dir = fixture._dir;
    drop((
        fixture.carrier,
        fixture.bucket,
        fixture.guards,
        fixture.calls,
    ));
    let fixture = Fixture::in_dir(dir, FLEET, SELF, ISSUER);
    forget_the_vaults_answer(&fixture);
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let book = guard.reply(&read(), FrameType::Response).await;
    assert_eq!(book.get("fleet_id"), Some(&Value::Null));
    assert!(book.get("membership").is_none());

    assert!(!set_fleet(&fixture, Err("the vault is away".into())).await);
    let book = guard.reply(&read(), FrameType::Response).await;
    assert_eq!(book.get("fleet_id"), Some(&Value::Null));

    // Back in the account, only the vault can tell the group.
    sign_in(&fixture, HOME);
    let book = guard.reply(&read(), FrameType::Response).await;
    assert_eq!(book.get("fleet_id"), None);
    assert_eq!(book["membership"].as_str().unwrap().len(), 32);
    let membership = book["membership"].clone();
    set_fleet(&fixture, Ok(Some(FLEET.into()))).await;
    let book = guard.reply(&read(), FrameType::Response).await;
    assert_eq!(book["fleet_id"], FLEET);
    assert_eq!(book["membership"], membership);
}

#[tokio::test]
async fn a_removed_computer_still_queues_revokes_and_denies_for_its_group() {
    let fixture = Fixture::new();
    remove(&fixture);
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let revoke = revoke(1, Computers::Fleet, &"9".repeat(32));
    let deny = deny(2, Computers::Fleet, ISSUER);
    for (method, record, params) in [
        (REVOKE_SIGN, &revoke, json!({"record": revoke})),
        (
            DENY_SIGN,
            &deny,
            json!({"record": deny, "payload_b64url": URL_SAFE_NO_PAD.encode(PAYLOAD)}),
        ),
    ] {
        let request = json!({"method": method, "params": params});
        let reply = guard.reply(&request, FrameType::Response).await;
        assert_eq!(reply, json!({"queued": true, "record_id": id(record)}));
    }
    let queued = fixture.carrier.store.fleet_publications(FLEET).unwrap();
    assert_eq!(queued.len(), 2);
}

/// The vault's answer to a signing request while this computer is removed from its account.
struct RemovedAnswer;

#[async_trait::async_trait]
impl LocalManagementCall for RemovedAnswer {
    async fn call_management(&self, _: &str, _: Vec<u8>, _: Duration) -> Result<Vec<u8>, String> {
        let refusal = json!({"code": "computer_removed", "class": "permanent"});
        Ok(json!({"result": {"error": refusal}})
            .to_string()
            .into_bytes())
    }
}

/// A vault that refuses while this computer is removed from its account, and lists what
/// it was asked to sign.
struct Vault {
    inner: MemorySigner,
    removed: Mutex<bool>,
    asked: Mutex<Vec<&'static str>>,
}

#[async_trait::async_trait]
impl FleetSigner for Vault {
    async fn sign(&self, record: &[u8]) -> Result<FleetSignature, SignError> {
        self.asked
            .lock()
            .unwrap()
            .push(match Record::decode(record).unwrap() {
                Record::Revoke(_) => "revoke",
                Record::Deny(_) => "deny",
                _ => "another",
            });
        let removed = *self.removed.lock().unwrap();
        if removed {
            publish::sign_via_vault(&RemovedAnswer, record).await
        } else {
            self.inner.sign(record).await
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_removed_computers_queue_waits_by_the_hour_and_goes_out_when_it_is_back() {
    let mut fixture = Fixture::new();
    let vault = Arc::new(Vault {
        inner: MemorySigner(SigningKey::from_bytes(&[40; 32])),
        removed: Mutex::new(true),
        asked: Mutex::default(),
    });
    install_self_key(&fixture.carrier, &vault.inner.0);
    Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(vault.clone());
    remove(&fixture);
    let revoke = revoke(1, Computers::Fleet, &"9".repeat(32));
    let canonical = revoke.canonical_bytes().unwrap();
    let store = &fixture.carrier.store;
    store
        .fleet_queue_revoke(
            FLEET,
            &id(&revoke),
            &fingerprint(&canonical),
            ISSUER,
            &canonical,
        )
        .unwrap();
    queue(&fixture.carrier, &deny(2, Computers::Fleet, ISSUER), false);
    let waiting = || store.fleet_publications(FLEET).unwrap().len();
    let asked = || vault.asked.lock().unwrap().clone();

    let carrier = fixture.carrier.clone();
    let publishing = tokio::spawn(async move { carrier.drive_outbox().await });
    until("the vault refuses both", || asked().len() == 2).await;
    assert_eq!(asked(), ["revoke", "deny"]);
    tokio::time::sleep(Duration::from_secs(59 * 60)).await;
    assert_eq!(asked().len(), 2, "a refusal waits for an hour");
    tokio::time::sleep(Duration::from_secs(2 * 60)).await;
    assert_eq!(asked().len(), 4);
    assert_eq!(waiting(), 2, "both stay queued");

    // The vault learns from the list of paired devices that the computer is
    // back, and the first requests can be faster than that.
    let back = Instant::now();
    sign_in(&fixture, HOME);
    until("both are tried again", || asked().len() == 6).await;
    assert!(back.elapsed() < Duration::from_millis(500));
    *vault.removed.lock().unwrap() = false;
    until("both are published", || waiting() == 0).await;
    assert!(back.elapsed() < Duration::from_secs(10));
    publishing.abort();
}
