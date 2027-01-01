use super::*;
use crate::{
    common::{
        conformance::serving::next_snapshot,
        conformance_peer::ConformancePeer,
        release_phone::{prove_release_build, seed_phone_key},
        seed_roster_class,
    },
    first_day::{account_service::ACCOUNT_TOKEN, ask},
    introduce::{first_pairing, phone as wire_phone, seed_approval},
    reference_leaf::app_stdio::support::App,
};
use cortexkit_add_computer::{
    write_statements, Approval, Approver, ApproverClass, ApprovingDevice, Entered, PairedComputer,
    Receipt, Recipient, Statement, StatementEntry,
};
use cortexkit_fed_client::CredentialStore;
use fed_app_stdio::Device;
use fed_core::{frame::CallFrameKind, time::now_ms};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::sync::{Arc, OnceLock};

pub(super) const PHONE: &str = "Add-computer phone";
const PAGE: &str = "callosum.computer_page_read";
const READY: &str = "callosum.computer_approval_ready";
const DELIVER: &str = "callosum.computer_approval_deliver";

pub(super) struct Phone {
    identity: DeviceKeypair,
    studio: SigningKey,
    server: SigningKey,
    release: [OnceLock<SigningKey>; 2],
}

impl Phone {
    fn new() -> Self {
        Self {
            identity: DeviceKeypair::generate_for_app().unwrap(),
            studio: SigningKey::from_slice(&[21; 32]).unwrap(),
            server: SigningKey::from_slice(&[22; 32]).unwrap(),
            release: Default::default(),
        }
    }

    pub(super) fn prepare(&self, store: &Path, computer: &str) -> Value {
        let public = self.identity.public();
        seed_roster_class(store, public, Some("phone"), None);
        first_pairing(store, public);
        seed_approval(
            store,
            public,
            if computer == S1 {
                &self.studio
            } else {
                &self.server
            },
            None,
        );
        // The reference app has no hardware attestation. Pre-stage the release
        // proof's public half; each session still proves possession.
        assert!(self.release[usize::from(computer == S2)]
            .set(seed_phone_key(store, public))
            .is_ok());
        json!({"name":PHONE,"public_key_hex":public.to_hex(),"bind_identity":{"session":"test-phone"}})
    }

    async fn enroll(&self, rig: &Rig) -> (Arc<Device>, App, String) {
        let device = Arc::new(Device::new(self.identity.clone()).with_plain_http(true));
        let mut phone = App::start(Arc::clone(&device));
        let joined = ask(&mut phone, "the phone joins the account", json!({"id":"join","op":"join",
            "control_url":rig.service.base_url(),"account_id":ACCOUNT,"account_token":ACCOUNT_TOKEN,"device_name":PHONE})).await;
        assert_eq!(
            joined["ok"]["public_key"],
            self.identity.public().to_hex(),
            "{joined}"
        );
        until(
            "the enrolled phone authenticated to the account control service",
            || rig.service.is_connected(&self.identity.public().to_hex()),
        )
        .await;
        let token = rig.service.register_phone_at_account(
            &self.identity.public().to_hex(),
            *self.studio.verifying_key(),
        );
        let (_, pin) = device
            .store()
            .account_pin()
            .unwrap()
            .expect("the enrolled phone has the verified account key");
        assert_eq!(
            pin.ed25519_pubkey_hex,
            rig.service.account_key()["public_key"]
        );
        (device, phone, token)
    }

    async fn live_session(&self, host: &Host, computer: &Computer) -> ConformancePeer {
        let mut link = wire_phone::dial(
            &host.daemon,
            &host.home.address,
            computer,
            &self.identity,
            "phone-approval",
            &["mgmt-v1", "effects-v1", "effects-v2"],
        )
        .await;
        link.hello().await;
        prove_release_build(
            &mut link,
            self.release[usize::from(computer.name == S2)]
                .get()
                .unwrap(),
        )
        .await;
        timeout(WAIT, async {
            loop {
                let (_, catalog) = next_snapshot(&mut link).await;
                let operations = entries(&catalog, "modules")
                    .find(|module| module["module_id"] == "callosum")
                    .map(|module| &module["management"]);
                if operations.is_some_and(|operations| {
                    [PAGE, READY, DELIVER].iter().all(|wanted| {
                        entries(operations, "operations")
                            .any(|operation| operation["name"] == *wanted)
                    })
                }) {
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{} did not publish phone approval operations after verifying the release proof",
                computer.name
            )
        });
        link
    }
}

async fn phone_call(
    link: &mut ConformancePeer,
    seq: u64,
    op: &str,
    mutating: bool,
    params: Value,
) -> (CallFrameKind, Value) {
    wire_phone::request(link, seq, op, mutating, params).await;
    wire_phone::terminal(link, seq).await
}

async fn ready(link: &mut ConformancePeer, seq: u64) -> Value {
    let (kind, reply) = phone_call(link, seq, READY, false, json!({})).await;
    assert_eq!(
        kind,
        CallFrameKind::Response,
        "the paired phone can't read approval readiness: {reply}"
    );
    reply
}

async fn recipient(link: &mut ConformancePeer, computer: &Computer, phone: &Phone) -> Recipient {
    let (kind, page) = phone_call(link, 5, PAGE, false, json!({})).await;
    assert_eq!(
        kind,
        CallFrameKind::Response,
        "{} didn't return the phone's paired devices: {page}",
        computer.name
    );
    let fingerprint = phone.identity.public().fingerprint();
    assert_eq!(page["phone"], fingerprint);
    let phone_row =
        peer(&page, &fingerprint).expect("the phone's own pairing must be on its computer page");
    Recipient {
        device_key: computer.public().to_hex(),
        pairing_id: text(phone_row, "pairing_id").into(),
    }
}

fn sign(key: &SigningKey, bytes: &[u8]) -> Signature {
    let signature: Signature = key.sign(bytes);
    signature.normalize_s().unwrap_or(signature)
}

async fn phone_route(
    rig: &Rig,
    x: &Exchange,
    token: &str,
    method: &str,
    suffix: &str,
    body: Option<Value>,
    expected: u16,
) -> Value {
    let (status, reply) = http(
        &rig.service,
        method,
        &format!("/v1/device/adds/{}{suffix}", x.id),
        Some(token),
        body,
    )
    .await;
    assert_eq!(status, expected, "the phone's {method} {suffix}: {reply}");
    reply
}

#[derive(Clone, Copy)]
enum ServerStatement {
    Registered,
    UnknownKey,
    RemovedKey,
}

async fn phone_add(mode: ServerStatement) {
    let phone = Phone::new();
    let rig = Rig::start(false, false, Some(&phone)).await;
    let (device, _app, token) = phone.enroll(&rig).await;
    // The app owns the enrollment. Use the existing release-phone wire rig for
    // the two ordinary sessions, since the stdio frontend has no proof hook.
    let mut studio = phone.live_session(&rig.s1, &rig.studio).await;
    let mut server = phone.live_session(&rig.s2, &rig.server).await;
    assert_eq!(ready(&mut studio, 1).await, json!({"ready":true}));
    assert_eq!(ready(&mut server, 1).await, json!({"ready":true}));
    if matches!(mode, ServerStatement::RemovedKey) {
        let (kind, reply) = phone_call(
            &mut server,
            2,
            "callosum.consent_key_remove",
            true,
            json!({}),
        )
        .await;
        assert_eq!(
            kind,
            CallFrameKind::Response,
            "phone couldn't remove its key on S2: {reply}"
        );
        assert_eq!(
            ready(&mut server, 3).await,
            json!({"ready":false,"reason":"no_approval_key"})
        );
    }
    let x = Exchange::start(&rig, DeviceKeypair::generate().unwrap()).await;
    let fresh_questions = rig.n.questions().len();
    let entered = Entered::scanned(&x.qr).expect("scan the QR shown by N");
    let (status, taken) = http(
        &rig.service,
        "POST",
        "/v1/device/adds/take",
        Some(&token),
        Some(json!({"find":entered.finder()})),
    )
    .await;
    assert_eq!(status, 200, "the phone takes the request: {taken}");
    assert_eq!(taken["request_id"], x.id);
    let m0 = URL_SAFE_NO_PAD.decode(text(&taken, "m0")).unwrap();
    let (responder, m1) = Approver::begin(entered, &x.id, &m0).unwrap();
    phone_route(
        &rig,
        &x,
        &token,
        "POST",
        "/messages",
        Some(json!({"n":1,"body":URL_SAFE_NO_PAD.encode(m1)})),
        200,
    )
    .await;
    let answer = x.message(&rig, 1, "new-message", "m1", "m2").await;
    let m2 = URL_SAFE_NO_PAD.decode(text(&answer, "m2")).unwrap();
    let (decision, about) = responder.read(&m2).expect("the phone authenticates N");
    assert_eq!(about.name, N);
    let network = phone_route(&rig, &x, &token, "GET", "?after=1", None, 200).await;
    assert_eq!(network["network"]["kind"], "same");
    assert_eq!(network["messages"][0]["body"], answer["m2"]);
    let challenge = phone_route(&rig, &x, &token, "POST", "/challenge", Some(json!({"action":"approve",
        "x25519_pubkey_hex":about.device_key,"ed25519_pubkey_hex":about.ed25519,"machine_ed25519_pubkey_hex":about.machine_key,
        "name":about.name,"platform":about.platform,"network":"same"})), 200).await;
    assert_eq!(
        challenge["m0_sha256"],
        hex::encode(Sha256::digest(&m0)),
        "the challenge must bind to the phone's exchange"
    );
    let (_, pin) = device.store().account_pin().unwrap().unwrap();
    let approval = Approval {
        approval_id: Approval::random_id(),
        account: cortexkit_add_computer::Account {
            id: ACCOUNT.to_owned(),
            key_id: pin.key_id,
            public_key: pin.ed25519_pubkey_hex,
        },
        approver: ApprovingDevice {
            device_key: phone.identity.public().to_hex(),
            ed25519: phone.identity.cloud_signing_public_hex().unwrap(),
            class: ApproverClass::Phone,
            name: PHONE.to_owned(),
            machine_id: None,
        },
        computers: [&rig.studio, &rig.server]
            .into_iter()
            .map(|computer| PairedComputer {
                device_key: computer.public().to_hex(),
                machine_id: computer.machine_id.clone(),
                name: computer.name.to_owned(),
            })
            .collect(),
        replaces: None,
        effective_after_ms: 0,
        proof: None,
    };
    let (await_receipt, m3) = decision
        .approve(&approval)
        .expect("the phone sends the decision after one yes");
    phone_route(
        &rig,
        &x,
        &token,
        "POST",
        "/messages",
        Some(json!({"n":3,"body":URL_SAFE_NO_PAD.encode(m3)})),
        200,
    )
    .await;
    x.message(&rig, 3, "new-approval", "m3", "m4").await;
    let receipt = phone_route(&rig, &x, &token, "GET", "?after=2", None, 200).await;
    assert_eq!(receipt["messages"][0]["n"], 4);
    let m4 = URL_SAFE_NO_PAD
        .decode(text(&receipt["messages"][0], "body"))
        .unwrap();
    let Receipt::Stored(stored) = await_receipt.read(&m4).unwrap() else {
        panic!("N didn't store the approval");
    };
    let s1 = Statement::new(
        &stored,
        vec![recipient(&mut studio, &rig.studio, &phone).await],
        now_ms(),
        now_ms() + 60_000,
    )
    .unwrap();
    let s2 = Statement::new(
        &stored,
        vec![recipient(&mut server, &rig.server, &phone).await],
        now_ms(),
        now_ms() + 60_000,
    )
    .unwrap();
    let authorization_hash: [u8; 32] = Sha256::digest(text(&challenge, "transcript")).into();
    let first = sign(
        &phone.studio,
        s1.combined_text(&authorization_hash).as_bytes(),
    );
    let unknown = SigningKey::from_slice(&[23; 32]).unwrap();
    let second_key = if matches!(mode, ServerStatement::UnknownKey) {
        &unknown
    } else {
        &phone.server
    };
    let second = sign(second_key, s2.text());
    let first_text = URL_SAFE_NO_PAD.encode(first.to_der().as_bytes());
    let second_text = URL_SAFE_NO_PAD.encode(second.to_der().as_bytes());
    let entry1 = StatementEntry {
        statement: &s1,
        signature: &first_text,
        approval_sha256: Some(&authorization_hash),
    };
    let entry2 = StatementEntry {
        statement: &s2,
        signature: &second_text,
        approval_sha256: None,
    };
    let direct = String::from_utf8(write_statements(&[entry1]).unwrap()).unwrap();
    let (kind, direct_reply) =
        phone_call(&mut studio, 6, DELIVER, true, json!({"statements":direct})).await;
    assert_eq!(
        kind,
        CallFrameKind::Response,
        "the valid phone statement must be accepted: {direct_reply}"
    );
    assert_eq!(
        direct_reply,
        json!({"state":"waiting","reason":"account"}),
        "S1 accepts the direct statement but N has not joined: {direct_reply}"
    );
    if !matches!(mode, ServerStatement::Registered) {
        let invalid = String::from_utf8(write_statements(&[entry2]).unwrap()).unwrap();
        let (_, refused) =
            phone_call(&mut server, 6, DELIVER, true, json!({"statements":invalid})).await;
        assert_eq!(
            refused["code"], "fed_bad_request",
            "S2 must refuse just the untrusted statement: {refused}"
        );
    }
    let carried = write_statements(&[entry1, entry2]).unwrap();
    let before = rig.service.statement_reads(&rig.server.public().to_hex());
    phone_route(
        &rig,
        &x,
        &token,
        "POST",
        "/statement",
        Some(json!({"statement":URL_SAFE_NO_PAD.encode(carried)})),
        204,
    )
    .await;
    let approved = phone_route(&rig, &x, &token, "POST", "/approve", Some(json!({"challenge_id":challenge["challenge_id"],
        "signature":hex::encode(first.to_bytes()),"statement_sha256":hex::encode(s1.statement_sha256())})), 200).await;
    assert_eq!(approved["add"]["state"], "ready");
    until(
        "S2 fetched the approval statements from the account service",
        || rig.service.statement_reads(&rig.server.public().to_hex()) > before,
    )
    .await;
    x.adopt(&rig).await;
    x.accept(&rig).await;
    let fp = x.fingerprint();
    poll(
        "S1 connects to N after the valid phone statement",
        async || rig.s1.rpc(DEVICES, json!({})).await,
        |view| peer(view, &fp).is_some_and(linked),
    )
    .await;
    if matches!(mode, ServerStatement::Registered) {
        rig.n_connected(&x).await;
        let inventory = rig.s2.rpc(DEVICES, json!({})).await;
        assert_eq!(
            peer(&inventory, &fp).unwrap()["introduced_by"]["kind"],
            "phone",
            "S2 must connect on the phone's statement, not an introduction by S1: {inventory}"
        );
        rig.call_server().await;
    } else {
        let inventory = rig.s2.rpc(DEVICES, json!({})).await;
        assert!(
            !peer(&inventory, &fp).is_some_and(paired),
            "an untrusted phone approval paired N with S2: {inventory}"
        );
        assert!(
            entries(&rig.status().await, "works_with")
                .filter(|row| row["name"] == S2)
                .all(|row| row["connected"] == false),
            "N must not be connected to S2 after an untrusted statement"
        );
    }
    rig.questions(0, 0, fresh_questions);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn phone_statement_direct_to_s1_and_carried_to_s2() {
    phone_add(ServerStatement::Registered).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn phone_statement_signed_by_an_unknown_key_does_not_pair() {
    phone_add(ServerStatement::UnknownKey).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn phone_statement_with_a_removed_key_does_not_pair() {
    phone_add(ServerStatement::RemovedKey).await;
}
