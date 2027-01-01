//! Three real computers: studio introduces server and laptop to each other
//! (fed-wire §3.12). Server asks its person, and only a paired app can answer.

use crate::common::{
    binary_cache::ckdev_binary,
    ckdev_callosum,
    conformance::serving::hello_params,
    conformance_peer::{ConformancePeer, ReadOutcome},
    seed_roster_class, DaemonRig,
};
use crate::first_day::{account_service::AccountService, sign_in};
use crate::remote_pairing::{call, start_computer_configured};
use base64::{engine::general_purpose::STANDARD, Engine};
use fed_core::{
    frame::{
        subscription_header, CallFrameKind, CallSurface, FedFrame, FedHeader, HelloAnnouncement,
    },
    identity::{DeviceKeypair, PublicKey},
};
use fed_module::DEVICES_READ_OPERATION;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};
use subc_client_rs::{ConsumerOptions, SubcConsumer};

pub(super) mod phone;

const WAIT: Duration = Duration::from_secs(60);

/// A computer, as the others pair it.
pub(super) struct Computer {
    pub(super) key: DeviceKeypair,
    pub(super) machine_id: String,
    pub(super) name: &'static str,
}

impl Computer {
    pub(super) fn new(name: &'static str) -> Self {
        Self {
            key: DeviceKeypair::generate().unwrap(),
            machine_id: uuid::Uuid::new_v4().simple().to_string(),
            name,
        }
    }

    pub(super) fn public(&self) -> PublicKey {
        self.key.public()
    }

    pub(super) fn fingerprint(&self) -> String {
        self.public().fingerprint()
    }
}

fn sql(store: &Path, statement: &str, params: impl rusqlite::Params) {
    let changed = rusqlite::Connection::open(store)
        .unwrap()
        .execute(statement, params)
        .unwrap();
    assert_eq!(changed, 1, "{statement}");
}

/// What a pairing by code leaves behind, before the daemon starts.
pub(super) fn seed_pairings(store: &Path, own: &Computer, peers: &[&Computer]) {
    std::fs::write(
        store.parent().unwrap().parent().unwrap().join("machine-id"),
        format!("{}\n", own.machine_id),
    )
    .unwrap();
    for peer in peers {
        seed_roster_class(
            store,
            peer.public(),
            Some("computer"),
            Some(&peer.machine_id),
        );
        first_pairing(store, peer.public());
    }
}

pub(super) fn first_pairing(store: &Path, peer: PublicKey) {
    sql(
        store,
        "UPDATE roster SET ceremony_counter = 1 WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
    );
}

/// Start a computer that is paired with `peers`, and sign it in to the account.
/// It decides about an introduction only once the account's device list is here.
async fn start(
    (binary, service): (&Path, &AccountService),
    own: &Computer,
    peers: &[(&Computer, Option<&str>)],
    script: &str,
    extra: impl IntoIterator<Item = Value>,
    configure_store: impl FnOnce(&Path),
) -> (DaemonRig, PathBuf, String, SubcConsumer) {
    let (rig, store, address) = start_computer_configured(
        binary,
        &own.key,
        peers[0].0.public(),
        peers[0].1,
        script,
        |profile| {
            let rows = profile["peers"].as_array_mut().unwrap();
            rows[0]["name"] = json!(peers[0].0.name);
            for (peer, address) in &peers[1..] {
                rows.push(
                    json!({"name": peer.name, "public_key_hex": peer.public().to_hex(),
                    "address": address, "bind_identity": {"session": peer.name}}),
                );
            }
            rows.extend(extra);
            profile["rendezvous"] = json!({"account": true, "control_url": service.control_url(),
                "relay_base_url": "wss://127.0.0.1:9"});
        },
        (
            |store: &Path| {
                let computers: Vec<_> = peers.iter().map(|(peer, _)| *peer).collect();
                seed_pairings(store, own, &computers);
                configure_store(store);
            },
            json!({}),
            // The person's answer comes over the network, on a busy host.
            "30000",
        ),
    )
    .await;
    sign_in(&rig, &ckdev_callosum(), service, own.name).await;
    let client = SubcConsumer::connect(&rig.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    (rig, store, address, client)
}

/// Read the device inventory until it is as expected.
async fn until(what: &str, client: &SubcConsumer, expected: impl Fn(&Value) -> bool) -> Value {
    let mut last = Value::Null;
    let reached = tokio::time::timeout(WAIT, async {
        loop {
            last = call(client, DEVICES_READ_OPERATION, json!({}))
                .await
                .unwrap();
            if expected(&last) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(reached.is_ok(), "never happened: {what}; last: {last:#}");
    last
}

fn row<'a>(devices: &'a Value, computer: &Computer) -> Option<&'a Value> {
    devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == computer.fingerprint() && row["trust"] == "verified")
}

/// Connect with the key in `key`, name `machine_id` in the hello, and return the
/// code with which the computer refuses the session.
async fn goodbye(
    address: &str,
    key: &Path,
    computer: &Computer,
    machine_id: Option<String>,
) -> String {
    let mut peer = ConformancePeer::dial(
        address,
        key,
        &computer.public().to_hex(),
        hello_params(
            &uuid::Uuid::new_v4().to_string(),
            &["mgmt-v1"],
            &uuid::Uuid::new_v4().to_string(),
        ),
    )
    .await;
    peer.try_hello_announcing(&HelloAnnouncement {
        machine_id,
        ..Default::default()
    })
    .await
    .unwrap();
    match peer.read(WAIT).await {
        ReadOutcome::Bye(code) => code,
        other => panic!("the session wasn't refused: {other:?}"),
    }
}

async fn frame(peer: &mut ConformancePeer, wanted: impl Fn(&FedHeader) -> bool) -> FedFrame {
    tokio::time::timeout(WAIT, async {
        loop {
            match peer.read(WAIT).await {
                ReadOutcome::Frame(frame) if wanted(&frame.header) => return *frame,
                ReadOutcome::Frame(frame)
                    if matches!(frame.header, FedHeader::SubscriptionRefused { .. }) =>
                {
                    panic!("the app may not watch: {frame:?}")
                }
                ReadOutcome::Frame(_) => {}
                other => panic!("the app's session ended: {other:?}"),
            }
        }
    })
    .await
    .expect("the expected frame never came")
}

fn approval_params(question: &Value, approval: &SigningKey) -> Value {
    let text = |name: &str| question[name].as_str().unwrap().to_owned();
    let statement = serde_json::to_string(&BTreeMap::from([
        ("answer", "approve".to_owned()),
        ("computer", text("computer")),
        ("device_fingerprint", text("device_fingerprint")),
        ("expires_at_ms", question["expires_at_ms"].to_string()),
        ("pairing_id", text("pairing_id")),
        ("request_id", text("request_id")),
        ("summary_sha256", text("summary_sha256")),
        ("v", "cortexkit-operator-presence-any-v1".to_owned()),
    ]))
    .unwrap();
    let signature: Signature = approval.sign(statement.as_bytes());
    json!({
        "request_id": question["request_id"],
        "statement": statement,
        "signature": STANDARD.encode(signature.to_der().as_bytes()),
    })
}

pub(super) fn seed_approval(
    store: &Path,
    peer: PublicKey,
    key: &SigningKey,
    voucher: Option<PublicKey>,
) {
    sql(
        store,
        "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms,
             source, vouched_by, fleet_since_ms)
         SELECT ?1, incarnation || ':1', ?2, 0, ?3, ?4, 0 FROM fed_identity WHERE id = 0",
        rusqlite::params![
            peer.to_hex(),
            key.verifying_key().to_encoded_point(false).as_bytes(),
            if voucher.is_some() { "vouched" } else { "self" },
            voucher.map(|key| key.to_hex()),
        ],
    );
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn introduce_pairs_two_computers_after_a_yes_on_a_paired_app() {
    let binary = ckdev_binary(PathBuf::from(
        std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
            .expect("set CALLOSUM_OPERATOR_TEST_DAEMON"),
    ));
    let studio = Computer::new("studio");
    let server = Computer::new("server");
    let laptop = Computer::new("laptop");
    // Alfonso runs on this one. An app whose key the studio vouched for couldn't answer a
    // question that the studio itself raises.
    let den = Computer::new("den");
    let app = DeviceKeypair::generate().unwrap();
    let excluded_app = DeviceKeypair::generate().unwrap();
    let approval = SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let excluded_approval = SigningKey::from_slice(&[0x5b; 32]).unwrap();

    let service = AccountService::start().await;
    let on = (binary.as_path(), &service);
    // Nobody can be asked at the server itself.
    let (server_rig, _, server_address, server_client) = start(
        on,
        &server,
        &[(&studio, None)],
        "unavailable\n",
        [
            json!({"name": "Alfonso", "public_key_hex": app.public().to_hex(),
                "bind_identity": {"session": "alfonso"}}),
            json!({"name": "Studio app", "public_key_hex": excluded_app.public().to_hex(),
                "bind_identity": {"session": "studio-app"}}),
        ],
        |store| {
            for (peer, voucher, key) in [
                (app.public(), den.public(), &approval),
                (excluded_app.public(), studio.public(), &excluded_approval),
            ] {
                seed_roster_class(store, peer, Some("app"), None);
                first_pairing(store, peer);
                seed_approval(store, peer, key, Some(voucher));
            }
        },
    )
    .await;
    // The laptop lets the studio add computers, so it needs no question.
    let (_laptop_rig, _, laptop_address, laptop_client) =
        start(on, &laptop, &[(&studio, None)], "", None, |store| {
            sql(
                store,
                "INSERT INTO remote_pair_permissions
                     (peer_pubkey_hex, pairing_generation, phone, app, computer)
                 VALUES (?1, 1, 0, 0, 1)",
                [studio.public().to_hex()],
            );
        })
        .await;

    let app_key = server_rig.rig.join("app.key");
    app.save(&app_key).unwrap();
    let mut alfonso = ConformancePeer::dial(
        &server_address,
        &app_key,
        &server.public().to_hex(),
        hello_params(
            &uuid::Uuid::new_v4().to_string(),
            &["mgmt-v1", "subscribe-v1", "effects-v1", "effects-v2"],
            &uuid::Uuid::new_v4().to_string(),
        ),
    )
    .await;
    alfonso.hello().await;
    alfonso.keepalives_during_hold(true);
    let watch = subscription_header(&FedHeader::Subscribe {
        id: 1,
        module: "callosum".into(),
        op: "callosum.presence_watch".into(),
    })
    .unwrap();
    alfonso
        .send_frame(&watch, br#"{"any_device":true,"results":true}"#)
        .await;
    frame(&mut alfonso, |header| {
        matches!(header, FedHeader::Open { id: 1 })
    })
    .await;
    let mut excluded = phone::dial(
        &server_rig,
        &server_address,
        &server,
        &excluded_app,
        "studio-app",
        &["mgmt-v1", "subscribe-v1"],
    )
    .await;
    excluded.hello().await;
    phone::watch(&mut excluded).await;

    let (_studio_rig, _, _, studio_client) = start(
        on,
        &studio,
        &[
            (&server, Some(&server_address)),
            (&laptop, Some(&laptop_address)),
        ],
        "approve\n",
        None,
        |_| {},
    )
    .await;
    // Both tell the studio over the wire that they aren't paired with each other.
    until("the pair is listed as missing", &studio_client, |devices| {
        devices["missing_links"][0]["state"] == "not_paired"
    })
    .await;
    let introduced = call(
        &studio_client,
        "callosum.introduce",
        json!({"left": server.fingerprint(), "right": laptop.fingerprint()}),
    )
    .await
    .unwrap();
    assert_eq!(introduced["state"], "waiting");

    // The question reaches the app through the service, on the route that
    // Connected Devices opened to itself.
    let question = frame(&mut alfonso, |header| {
        matches!(header, FedHeader::Notice { id: 1 })
    })
    .await;
    let question: Value = serde_json::from_slice(&question.body).unwrap();
    let summary = question["summary"].as_str().unwrap();
    assert!(
        summary.contains("with \"laptop\"") && summary.contains("\"studio\" vouches for it"),
        "{question}"
    );
    assert_eq!(question["any_device"], true, "{question}");
    // The recipient asks the app vouched for by an independent computer. It
    // leaves out the app vouched for by Studio, which made the introduction.
    let absence = Duration::from_millis(250);
    let withheld = tokio::time::timeout(absence, async {
        loop {
            match excluded.read(WAIT).await {
                ReadOutcome::Frame(frame) => assert!(
                    !matches!(frame.header, FedHeader::Notice { id: 1 }),
                    "{frame:?}"
                ),
                other => panic!("the excluded app's session ended: {other:?}"),
            }
        }
    })
    .await;
    assert!(withheld.is_err());
    let on_server = call(&server_client, DEVICES_READ_OPERATION, json!({}))
        .await
        .unwrap();
    assert!(row(&on_server, &laptop).is_none(), "nothing before the yes");

    let answer = approval_params(&question, &approval);
    alfonso
        .call(
            1,
            "callosum",
            Some(&CallSurface::Management),
            Some(true),
            None,
            20_000,
            &json!({"method": "callosum.presence_answer", "params": answer}),
        )
        .await;
    // The local reply and the service verdict travel independently. Only the
    // two watch notices have a fixed order.
    let mut notices = Vec::new();
    let mut answered = false;
    for _ in 0..3 {
        let next = frame(&mut alfonso, |header| {
            matches!(header, FedHeader::CallFrame { effect, last: true, .. } if effect.seq == 1)
                || matches!(header, FedHeader::Notice { id: 1 })
        })
        .await;
        match next.header {
            FedHeader::CallFrame {
                kind: CallFrameKind::Response,
                ..
            } => {
                assert!(!answered);
                answered = true;
            }
            FedHeader::Notice { .. } => {
                notices.push(serde_json::from_slice::<Value>(&next.body).unwrap())
            }
            _ => panic!("unexpected answer: {next:?}"),
        }
    }
    assert!(answered);
    assert_eq!(notices.len(), 2);
    for notice in &notices {
        assert_eq!(notice["request_id"], question["request_id"]);
        assert_eq!(notice["ended"], "answered");
    }
    assert!(notices[0].get("result").is_none());
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(answer["statement"].as_str().unwrap())
        .chain_update([0])
        .chain_update(
            STANDARD
                .decode(answer["signature"].as_str().unwrap())
                .unwrap(),
        )
        .finalize();
    assert_eq!(
        notices[1]["result"],
        json!({"counted":true,"answer_sha256":format!("{digest:x}")})
    );

    let through_studio = json!({"fingerprint": studio.fingerprint(), "name": "studio"});
    for (client, other) in [(&server_client, &laptop), (&laptop_client, &server)] {
        let devices = until("the other computer is paired", client, |devices| {
            row(devices, other).is_some()
        })
        .await;
        assert_eq!(
            row(&devices, other).unwrap()["introduced_by"],
            through_studio
        );
    }
    until("the studio's page has no gap", &studio_client, |devices| {
        devices.get("missing_links").is_none()
    })
    .await;

    let laptop_key = server_rig.rig.join("laptop.key");
    laptop.key.save(&laptop_key).unwrap();

    // A hello without a machine id settles nothing: the pairing stays.
    assert_eq!(
        goodbye(&server_address, &laptop_key, &server, None).await,
        "fed_machine_unproven"
    );
    let devices = call(&server_client, DEVICES_READ_OPERATION, json!({}))
        .await
        .unwrap();
    assert!(row(&devices, &laptop).is_some(), "{devices:#}");

    // Somebody has the laptop's key, but on another computer. The server ends
    // the pairing, and the studio learns why.
    let another = uuid::Uuid::new_v4().simple().to_string();
    goodbye(&server_address, &laptop_key, &server, Some(another)).await;
    until("the server unpaired it", &server_client, |devices| {
        row(devices, &laptop).is_none()
    })
    .await;
    let devices = until("the studio's page says why", &studio_client, |devices| {
        devices["missing_links"][0]["state"] == "refused"
    })
    .await;
    let missing = &devices["missing_links"][0];
    assert_eq!(missing["reason"], "changed", "{missing}");
    assert_eq!(missing["on"], server.fingerprint(), "{missing}");
}
