//! A device's removal of itself, with the service's recorded route for a phone's approval key.
//! The same route for the device key differs only in the key id and the line's tag.

use cortexkit_fed_client::approvals::{ApprovalKey, LastApproverWarning, OwnRemoval};
use fed_core::{
    identity::ProviderError,
    rdv::approval_wire::{fingerprint_code, RemovalChallenge},
};

use super::{super::ABSENCE, *};

const CHALLENGE: &str = "/v1/device/removals/self/challenge";
const REMOVE: &str = "/v1/device/removals/self";
const OTHER_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
const OTHER_ED: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
/// Stands for any text that the service chooses.
const SECRET: &str = "text of the service";

/// The key that signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    Device,
    Approval,
}

const KEYS: [Key; 2] = [Key::Device, Key::Approval];

/// The device key, counting its signatures.
struct Device {
    key: DeviceKeypair,
    signed: AtomicUsize,
}

impl Device {
    fn new() -> Self {
        Self {
            key: recorded_device().signer,
            signed: AtomicUsize::new(0),
        }
    }

    fn signed(&self) -> usize {
        self.signed.load(Ordering::SeqCst)
    }
}

impl CloudSigner for Device {
    fn public_key(&self) -> Result<[u8; 32], ProviderError> {
        CloudSigner::public_key(&self.key)
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], ProviderError> {
        self.signed.fetch_add(1, Ordering::SeqCst);
        CloudSigner::sign(&self.key, message)
    }
}

/// The line the service builds from the members of a challenge.
fn line(challenge: &Value) -> String {
    let key = if challenge["actor_key_id"] == "-" {
        "ck-device-removal"
    } else {
        "ck-phone-device-removal"
    };
    let tag = format!("{key}-{}-v1", text(challenge, "action"));
    let members = "account lifecycle_generation removal_id removal_version kind target_roster \
        target_device_id target_approval_generation target_approval_fingerprint actor_roster \
        actor_device_id actor_approval_generation actor_key_id challenge_id nonce expires_at_ms";
    [tag.as_str(), "account.cortexkit.io"]
        .into_iter()
        .chain(members.split_whitespace().map(|name| text(challenge, name)))
        .collect::<Vec<_>>()
        .join("|")
}

fn challenge(key: Key) -> Value {
    let mut challenge: Value =
        serde_json::from_str(text(&route("selfRevoke"), "challenge_body")).unwrap();
    assert_eq!(challenge["transcript"], line(&challenge));
    if key == Key::Device {
        challenge["actor_key_id"] = json!("-");
        challenge["transcript"] = json!(line(&challenge));
    }
    challenge
}

/// The service's answer to a removal that counted, in this state.
fn stored(state: &str) -> Value {
    let mut stored: Value =
        serde_json::from_str(text(&route("selfRevoke"), "success_body")).unwrap();
    stored["removal"]["state"] = json!(state);
    stored
}

/// What `register_key` returned to the recorded phone.
fn own_registration() -> PhoneRegistration {
    PhoneRegistration {
        device_id: recorded_device().x25519.to_hex(),
        approval_generation: "3".into(),
        ..registration()
    }
}

fn own_client(service: &Service) -> ApprovalClient {
    ApprovalClient::new(&service.config, recorded_device().x25519).unwrap()
}

async fn prepared(key: Key, answers: impl IntoIterator<Item = Reply>) -> Service {
    let service = Service::new().await;
    service.set(CHALLENGE, [ok(challenge(key))]);
    service.set(REMOVE, answers);
    service
}

struct Run {
    result: Result<OwnRemoval, ApprovalError>,
    /// How many signatures each of the two keys made.
    device: usize,
    approval: usize,
}

impl Run {
    /// Signatures of the key that had to sign. The other one never does.
    fn signed(&self, key: Key) -> usize {
        let (right, wrong) = match key {
            Key::Device => (self.device, self.approval),
            Key::Approval => (self.approval, self.device),
        };
        assert_eq!(wrong, 0, "{key:?}");
        right
    }
}

async fn remove(service: &Service, key: Key) -> Run {
    let (device, person) = (Device::new(), Person::new());
    let registration = own_registration();
    let approval = (key == Key::Approval).then_some(ApprovalKey {
        registration: &registration,
        signer: &person,
    });
    let client = own_client(service);
    let result = guarded(client.remove_this_device(ACCOUNT, &device, approval)).await;
    Run {
        result,
        device: device.signed(),
        approval: person.asked(),
    }
}

/// The signed request went out twice unchanged. If the outcome was still open then, the first
/// request of all, which asks for a challenge, followed once more.
fn assert_repeated(service: &Service, asked_again: bool, name: &str) {
    let mut sent = service.take_requests();
    if asked_again {
        let question = sent.pop().unwrap();
        assert_eq!(question, sent[0], "{name}");
    }
    let paths: Vec<_> = sent.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, [CHALLENGE, REMOVE, REMOVE], "{name}");
    assert_eq!(sent[1], sent[2], "{name}");
}

/// The members of a request that has only text members.
fn members(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

fn refusal(status: u16, code: &'static str) -> (Reply, ApprovalError) {
    let retry_after_s = matches!(status, 429 | 503).then_some(60);
    let mut body = json!({ "error": code, "message": SECRET });
    if let Some(seconds) = retry_after_s {
        body["retry_after_s"] = json!(seconds);
    }
    let error = ApprovalError::Refused(Refusal {
        code,
        status,
        retry_after_s,
    });
    (answer(status, body), error)
}

fn account_deleted() -> (Reply, ApprovalError) {
    (
        answer(403, json!({"error": "account_deleted"})),
        ApprovalError::Terminal(TerminalReason::AccountDeleted),
    )
}

#[tokio::test]
async fn approvals_own_removal_sends_the_recorded_requests_without_a_token() {
    let route = route("selfRevoke");
    let recorded = |part: &str| text(&route[part], "body").to_owned();
    for key in KEYS {
        for state in ["retiring", "removed"] {
            let service = prepared(key, [ok(stored(state))]).await;
            let run = remove(&service, key).await;
            assert_eq!(run.result, Ok(OwnRemoval::Removed));
            assert_eq!(run.signed(key), 1);

            let sent = service.take_requests();
            let paths: Vec<_> = sent.iter().map(|(path, _)| path.as_str()).collect();
            assert_eq!(paths, [CHALLENGE, REMOVE]);
            let challenge = challenge(key);
            let signature = text(&members(&sent[1].1), "signature").to_owned();
            assert_eq!(
                sent[1].1,
                format!(
                    r#"{{"challenge_id":"{}","signature":"{signature}"}}"#,
                    text(&challenge, "challenge_id")
                )
            );
            let line = line(&challenge);
            match key {
                Key::Device => {
                    assert_eq!(
                        sent[0].1,
                        recorded("challenge_request").replace(
                            &format!(r#""actor_key_id":"{ID}""#),
                            r#""actor_key_id":"-""#
                        )
                    );
                    assert!(line.starts_with("ck-device-removal-authorize-v1|"));
                    let device = recorded_device();
                    let ed25519 = CloudSigner::public_key(&device.signer).unwrap();
                    let challenge: RemovalChallenge = serde_json::from_value(challenge).unwrap();
                    let built = challenge
                        .build_self(ACCOUNT, &device.x25519.to_hex(), &hex::encode(ed25519))
                        .unwrap();
                    assert_eq!(built.as_str(), line);
                    let signature = hex::decode(signature).unwrap().try_into().unwrap();
                    built.verify_ed25519(&ed25519, &signature).unwrap();
                }
                Key::Approval => {
                    assert_eq!(sent[0].1, recorded("challenge_request"));
                    assert_eq!(sent[1].1, recorded("decision_request"));
                    assert!(line.starts_with("ck-phone-device-removal-authorize-v1|"));
                    Person::new()
                        .public()
                        .verify(line.as_bytes(), &signature.parse().unwrap())
                        .unwrap();
                }
            }

            // The other routes do send the token, so its absence would show here too.
            let heads = std::mem::take(&mut *service.heads.lock().unwrap());
            assert_eq!(heads.len(), 2);
            assert!(heads.iter().all(|head| !head.contains("authorization")));
            list(&service).await.unwrap();
            let heads = service.heads.lock().unwrap();
            assert!(heads
                .iter()
                .all(|head| head.contains("\r\nauthorization: bearer ")));
        }
    }
}

/// Only public data are needed from the companion key when an approval key signs.
struct RecordedCompanion([u8; 32]);

impl CloudSigner for RecordedCompanion {
    fn public_key(&self) -> Result<[u8; 32], ProviderError> {
        Ok(self.0)
    }

    fn sign(&self, _: &[u8]) -> Result<[u8; 64], ProviderError> {
        panic!("the registered approval key must sign")
    }
}

#[tokio::test]
async fn approvals_own_removal_warned_recording_requires_review_before_signing() {
    let recording = removal_recording("last approver: phone self challenge");
    let body = members(text(&recording["reply"], "body"));
    let device_id = text(&body, "target_device_id");
    let account = text(&body, "account");
    let service = Service::new().await;
    service.set(CHALLENGE, [recorded_removal_reply(&recording)]);
    let client =
        ApprovalClient::new(&service.config, PublicKey::from_hex(device_id).unwrap()).unwrap();
    let person = Person::new();
    let registration = PhoneRegistration {
        account: account.into(),
        lifecycle_generation: text(&body, "lifecycle_generation").into(),
        device_id: device_id.into(),
        approval_generation: text(&body, "actor_approval_generation").into(),
        phone_key_id: text(&body, "actor_key_id").into(),
        p256_pubkey_hex: person.public().to_hex(),
    };
    let approval = ApprovalKey {
        registration: &registration,
        signer: &person,
    };
    let companion = RecordedCompanion(
        hex::decode(text(&body, "ed25519_pubkey_hex"))
            .unwrap()
            .try_into()
            .unwrap(),
    );

    let result = guarded(client.remove_this_device(account, &companion, Some(approval))).await;
    assert_eq!(result, Err(ApprovalError::RemovalReviewRequired));
    assert_eq!(person.asked(), 0);
    let request = service.take_requests();
    assert_eq!(request.len(), 1);
    assert_eq!(request[0].0, CHALLENGE);
    assert_eq!(
        members(&request[0].1),
        members(text(&recording["request"], "body"))
    );

    let prepared = guarded(client.prepare_own_removal(account, &companion, Some(&registration)))
        .await
        .unwrap();
    assert_eq!(
        prepared.last_approver_warning(),
        LastApproverWarning::Warned
    );
    assert_eq!(prepared.device_id(), device_id);
    assert_eq!(prepared.account(), account);
    assert_eq!(prepared.expires_at_ms(), 1_924_779_900_000);
    assert_eq!(person.asked(), 0);
    // The warning recording stops at prepare. Build a matching success from the recorded
    // self-removal reply for Connected Devices, substituting the warned phone's identity.
    let mut decided = members(text(
        &removal_recording("Connected Devices: self removal")["reply"],
        "body",
    ));
    for field in [
        "removal_id",
        "target_device_id",
        "target_approval_fingerprint",
        "ed25519_pubkey_hex",
        "x25519_pubkey_hex",
    ] {
        decided["removal"][field] = body[field].clone();
    }
    decided["removal"]["platform"] = json!("ios");
    service.set(REMOVE, [ok(decided)]);
    let result = guarded(client.confirm_own_removal(&companion, Some(approval), prepared)).await;
    assert_eq!(result, Ok(OwnRemoval::Removed));
    assert_eq!(person.asked(), 1);
    let sent = service.take_requests();
    assert_eq!(sent[0], request[0]);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].0, REMOVE);
    let proof = members(&sent[1].1);
    assert_eq!(proof["challenge_id"], body["challenge_id"]);
    person
        .public()
        .verify(
            text(&body, "transcript").as_bytes(),
            &text(&proof, "signature").parse().unwrap(),
        )
        .unwrap();
    assert!(service
        .heads
        .lock()
        .unwrap()
        .iter()
        .all(|head| !head.contains("authorization:")));
}

/// One changed member at a time, with the recorded line and with the line that belongs to the
/// changed member, so that comparing the line alone wouldn't notice.
#[tokio::test]
async fn approvals_own_removal_refuses_a_challenge_with_any_other_member() {
    for key in KEYS {
        let good = challenge(key);
        let service = prepared(key, [answer(400, json!({"error": "invalid_request"}))]).await;
        let mut cases = Vec::new();
        for (member, value) in good.as_object().unwrap() {
            let mut bad = good.clone();
            bad[member] = match member.as_str() {
                "transcript" => json!(format!("{}1", value.as_str().unwrap())),
                "action" => json!("cancel"),
                "kind" => json!("rotate-token"),
                "nonce" => json!("BAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
                "ed25519_pubkey_hex" => json!(OTHER_ED),
                "target_roster" | "actor_roster" => json!("machine"),
                "target_approval_fingerprint" => json!("ab".repeat(32)),
                "target_device_id" | "x25519_pubkey_hex" | "actor_device_id" => json!(PHONE),
                "account" | "removal_id" | "challenge_id" | "actor_key_id" => json!(OTHER_ID),
                _ => json!("9"),
            };
            assert_ne!(bad[member], *value, "{member}");
            cases.push((member.clone(), bad.clone(), false));
            if member != "transcript" {
                bad["transcript"] = json!(line(&bad));
                // New with every challenge, so only the line can tell. A device key has no
                // record of its lifecycle either.
                let fresh =
                    ["removal_id", "challenge_id", "nonce", "expires_at_ms"].contains(&&**member);
                let unknown = key == Key::Device && member == "lifecycle_generation";
                cases.push((format!("{member}, consistent"), bad, fresh || unknown));
            }
        }
        assert_eq!(cases.len(), 39);

        // Several members at once, which agree with each other but not with this device.
        let edited = |edit: &dyn Fn(&mut Value)| {
            let mut bad = good.clone();
            edit(&mut bad);
            bad["target_approval_fingerprint"] = json!(
                fingerprint_code(
                    "rendezvous",
                    text(&bad, "target_device_id"),
                    text(&bad, "ed25519_pubkey_hex"),
                    Some(text(&bad, "x25519_pubkey_hex")),
                )
                .unwrap()
                .0
            );
            bad["transcript"] = json!(line(&bad));
            bad
        };
        cases.push((
            "another device".into(),
            edited(&|bad| {
                for member in ["target_device_id", "x25519_pubkey_hex", "actor_device_id"] {
                    bad[member] = json!(PHONE);
                }
            }),
            false,
        ));
        cases.push((
            "another device key".into(),
            edited(&|bad| bad["ed25519_pubkey_hex"] = json!(OTHER_ED)),
            false,
        ));
        cases.push((
            "another approval generation".into(),
            edited(&|bad| {
                for member in ["target_approval_generation", "actor_approval_generation"] {
                    bad[member] = json!("9");
                }
            }),
            // Only the registration of an approval key says which generation is the right one.
            key == Key::Device,
        ));

        for (name, served, signs) in cases {
            service.set(CHALLENGE, [ok(served)]);
            service.take_requests();
            let run = remove(&service, key).await;
            assert_eq!(run.signed(key), usize::from(signs), "{key:?} {name}");
            if signs {
                assert_eq!(service.posts(), [CHALLENGE, REMOVE], "{key:?} {name}");
            } else {
                assert_eq!(run.result, Err(ApprovalError::ChallengeMismatch), "{name}");
                assert_eq!(service.posts(), [CHALLENGE], "{key:?} {name}");
            }
        }

        // Each key also refuses the challenge that the other one would sign.
        let other = KEYS.into_iter().find(|other| *other != key).unwrap();
        service.set(CHALLENGE, [ok(challenge(other))]);
        let run = remove(&service, key).await;
        assert_eq!(run.result, Err(ApprovalError::ChallengeMismatch));
        assert_eq!(run.signed(key), 0);
    }
}

#[tokio::test]
async fn approvals_own_removal_first_answer_settles_it() {
    let conflict = refusal(409, "removal_conflict").0;
    let mut cases = vec![(conflict, Ok(OwnRemoval::Removed))];
    for (reply, error) in [
        refusal(400, "invalid_request"),
        refusal(401, "signature_invalid"),
        refusal(401, "approver_removed"),
        refusal(403, "account_not_active"),
        refusal(403, "device_approval_required"),
        refusal(409, "approver_changed"),
        refusal(409, "sequence_exhausted"),
        refusal(413, "payload_too_large"),
        refusal(429, "rate_limited"),
        account_deleted(),
    ] {
        cases.push((reply, Err(error)));
    }
    for key in KEYS {
        for (reply, expected) in &cases {
            // A second request would get the opposite answer.
            let second = if expected.is_ok() {
                refusal(401, "signature_invalid").0
            } else {
                ok(stored("removed"))
            };
            let service = prepared(key, [reply.clone(), second]).await;
            let run = remove(&service, key).await;
            assert_eq!(run.result, *expected, "{key:?} {reply:?}");
            assert_eq!(run.signed(key), 1);
            assert_eq!(service.posts(), [CHALLENGE, REMOVE], "{key:?} {reply:?}");
        }
    }
}

/// Only the device key takes a fresh challenge, and only once: an approval key would have to
/// ask the person again.
#[tokio::test]
async fn approvals_own_removal_signs_again_only_with_the_device_key() {
    for code in ["challenge_expired", "challenge_spent"] {
        let (over, error) = refusal(409, code);

        let service = prepared(Key::Approval, [over.clone(), ok(stored("removed"))]).await;
        let run = remove(&service, Key::Approval).await;
        assert_eq!(run.result, Err(error.clone()));
        assert_eq!(run.signed(Key::Approval), 1);
        assert_eq!(service.posts(), [CHALLENGE, REMOVE]);

        let mut fresh = challenge(Key::Device);
        fresh["challenge_id"] = json!(OTHER_ID);
        fresh["transcript"] = json!(line(&fresh));
        let first = ok(challenge(Key::Device));
        let service = prepared(Key::Device, [over.clone(), ok(stored("removed"))]).await;
        service.set(CHALLENGE, [first.clone(), ok(&fresh)]);
        let run = remove(&service, Key::Device).await;
        assert_eq!(run.result, Ok(OwnRemoval::Removed));
        assert_eq!(run.signed(Key::Device), 2);
        assert_eq!(service.posts(), [CHALLENGE, REMOVE, CHALLENGE, REMOVE]);
        let sent = service.take_requests();
        assert_eq!(sent[0], sent[2]);
        let last = members(&sent[3].1);
        assert_eq!(last["challenge_id"], OTHER_ID);
        let expected = CloudSigner::sign(&recorded_device().signer, line(&fresh).as_bytes());
        assert_eq!(last["signature"], hex::encode(expected.unwrap()));

        let service = prepared(Key::Device, [over.clone(), ok(stored("removed"))]).await;
        service.set(
            CHALLENGE,
            [
                first.clone(),
                Reply::Answer {
                    status: 200,
                    headers: "ck-last-approver: true\r\n".into(),
                    body: fresh.to_string(),
                },
            ],
        );
        let run = remove(&service, Key::Device).await;
        assert_eq!(run.result, Err(ApprovalError::RemovalReviewRequired));
        assert_eq!(run.signed(Key::Device), 1);
        assert_eq!(service.posts(), [CHALLENGE, REMOVE, CHALLENGE]);

        // The second round has no third one.
        let service = prepared(Key::Device, [over.clone()]).await;
        let run = remove(&service, Key::Device).await;
        assert_eq!(run.result, Err(error.clone()));
        assert_eq!(run.signed(Key::Device), 2);
        assert_eq!(service.posts(), [CHALLENGE, REMOVE, CHALLENGE, REMOVE]);

        // The rule for a lost answer holds in the second round too.
        let service = prepared(Key::Device, [over.clone(), Reply::Lost, over.clone()]).await;
        let run = remove(&service, Key::Device).await;
        assert_eq!(run.result, Ok(OwnRemoval::Unconfirmed { cause: error }));
        assert_eq!(run.signed(Key::Device), 2);
        assert_eq!(
            service.posts(),
            [CHALLENGE, REMOVE, CHALLENGE, REMOVE, REMOVE, CHALLENGE]
        );

        // Without a fresh challenge there is nothing to sign, and nothing has changed.
        let service = prepared(Key::Device, [over]).await;
        service.set(CHALLENGE, [first, Reply::Lost]);
        let run = remove(&service, Key::Device).await;
        assert_eq!(run.result, Err(ApprovalError::Transport));
        assert_eq!(run.signed(Key::Device), 1);
    }
}

/// The first answer is lost or can't be used, so the repeat has to say what happened.
#[tokio::test]
async fn approvals_own_removal_repeat_settles_only_what_it_can_know() {
    let removed = || Ok(OwnRemoval::Removed);
    let mut cases = Vec::new();
    for first in unusable().into_iter().chain([Reply::Lost]) {
        cases.push((first.clone(), ok(stored("retiring")), removed()));
        cases.push((first, refusal(409, "removal_conflict").0, removed()));
    }
    for (repeat, error) in [
        refusal(401, "signature_invalid"),
        refusal(409, "sequence_exhausted"),
    ] {
        cases.push((Reply::Lost, repeat, Err(error)));
    }
    for (repeat, cause) in [
        refusal(409, "challenge_expired"),
        refusal(409, "challenge_spent"),
        refusal(409, "approver_changed"),
        refusal(401, "approver_removed"),
        refusal(400, "invalid_request"),
        refusal(403, "account_not_active"),
        refusal(403, "device_approval_required"),
        refusal(413, "payload_too_large"),
        refusal(429, "rate_limited"),
        refusal(503, "approval_unavailable"),
        account_deleted(),
        (Reply::Lost, ApprovalError::Transport),
        (ok("cut o"), ApprovalError::InvalidReply),
        (
            answer(500, json!({"error": "internal", "message": "internal"})),
            ApprovalError::InvalidReply,
        ),
    ] {
        let unconfirmed = Ok(OwnRemoval::Unconfirmed { cause });
        cases.push((Reply::Lost, repeat, unconfirmed));
    }
    // All at once, because each repeat waits for a second.
    let cases = &cases;
    join_all(KEYS.into_iter().flat_map(|key| {
        cases
            .iter()
            .map(move |(first, repeat, expected)| async move {
                let name = format!("{key:?}: {first:?}, then {repeat:?}");
                // A third request would get this.
                let third = answer(599, "sent a third time");
                let service = prepared(key, [first.clone(), repeat.clone(), third]).await;
                let run = remove(&service, key).await;
                assert_eq!(run.result, *expected, "{name}");
                assert_eq!(run.signed(key), 1, "{name}");
                // After `approver_changed` the question couldn't tell anything.
                let open = matches!(expected, Ok(OwnRemoval::Unconfirmed { cause })
                    if *cause != refusal(409, "approver_changed").1);
                assert_repeated(&service, open, &name);
            })
    }))
    .await;
}

/// After an open repeat, the same question as at the start shows whether the device is gone.
#[tokio::test]
async fn approvals_own_removal_asks_once_whether_an_open_removal_counted() {
    let (gone, _) = refusal(404, "removal_not_found");
    let lost = || (Reply::Lost, ApprovalError::Transport);
    let mut cases = vec![
        (lost(), gone.clone(), None),
        (refusal(409, "challenge_expired"), gone.clone(), None),
        // An approval key was registered in between, so the question names the wrong key.
        (refusal(409, "approver_changed"), gone, Some(false)),
    ];
    for unclear in [
        refusal(400, "invalid_request").0,
        refusal(429, "rate_limited").0,
        refusal(503, "approval_unavailable").0,
        answer(400, json!({"error": "removal_not_found"})),
        ok("cut o"),
        Reply::Lost,
    ] {
        cases.push((refusal(409, "challenge_spent"), unclear, Some(true)));
    }
    let cases = &cases;
    join_all(KEYS.into_iter().flat_map(|key| {
        // `None` is a removal that counted; otherwise it stays open, with or without a question.
        cases
            .iter()
            .map(move |((repeat, cause), question, open)| async move {
                let name = format!("{key:?}: {repeat:?}, then {question:?}");
                let service = prepared(key, [Reply::Lost, repeat.clone()]).await;
                service.set(CHALLENGE, [ok(challenge(key)), question.clone()]);
                let run = remove(&service, key).await;
                let expected = match open {
                    None => OwnRemoval::Removed,
                    Some(_) => OwnRemoval::Unconfirmed {
                        cause: cause.clone(),
                    },
                };
                assert_eq!(run.result, Ok(expected), "{name}");
                assert_eq!(run.signed(key), 1, "{name}");
                assert_repeated(&service, *open != Some(false), &name);
            })
    }))
    .await;

    // A new challenge means that the device is still there. It isn't signed.
    for key in KEYS {
        let service = prepared(key, [Reply::Lost]).await;
        let mut fresh = challenge(key);
        fresh["challenge_id"] = json!(OTHER_ID);
        fresh["transcript"] = json!(line(&fresh));
        service.set(CHALLENGE, [ok(challenge(key)), ok(fresh)]);
        let run = remove(&service, key).await;
        let cause = ApprovalError::Transport;
        assert_eq!(run.result, Ok(OwnRemoval::Unconfirmed { cause }));
        assert_eq!(run.signed(key), 1);
        assert_repeated(&service, true, "a new challenge");
    }
}

/// The question has a shorter limit than other requests, because the person is waiting.
#[tokio::test]
async fn approvals_own_removal_waits_only_ten_seconds_for_the_last_question() {
    let service = prepared(Key::Device, [Reply::Lost]).await;
    service.set(CHALLENGE, [ok(challenge(Key::Device)), Reply::Silence]);
    let started = tokio::time::Instant::now();
    let skip = async {
        service.arrived(4).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::time::resume();
    };
    let (run, ()) = tokio::join!(remove(&service, Key::Device), skip);
    let cause = ApprovalError::Transport;
    assert_eq!(run.result, Ok(OwnRemoval::Unconfirmed { cause }));
    // Any other request may take 30 seconds.
    assert!(started.elapsed() < Duration::from_secs(25));
    assert_repeated(&service, true, "silence");
}

/// A view of something else, or of a removal that isn't decided, confirms nothing. Neither does
/// a refusal that the route doesn't have.
#[tokio::test]
async fn approvals_own_removal_takes_no_other_answer_for_its_own() {
    let mut replies = Vec::new();
    for state in ["pending", "cancelled", "rotated", "superseded", SECRET] {
        replies.push(ok(stored(state)));
    }
    let edited = |edit: &dyn Fn(&mut Value)| {
        let mut body = stored("removed");
        let view = &mut body["removal"];
        edit(view);
        view["target_approval_fingerprint"] = json!(
            fingerprint_code(
                "rendezvous",
                text(view, "target_device_id"),
                text(view, "ed25519_pubkey_hex"),
                Some(text(view, "x25519_pubkey_hex")),
            )
            .unwrap()
            .0
        );
        ok(body)
    };
    replies.extend([
        edited(&|view| view["removal_id"] = json!(OTHER_ID)),
        edited(&|view| view["account"] = json!(OTHER_ID)),
        edited(&|view| view["kind"] = json!("rotate-token")),
        edited(&|view| view["target_approval_generation"] = json!("9")),
        edited(&|view| view["ed25519_pubkey_hex"] = json!(OTHER_ED)),
        edited(&|view| {
            view["target_device_id"] = json!(PHONE);
            view["x25519_pubkey_hex"] = json!(PHONE);
        }),
    ]);
    for case in rows(&route("selfRevoke"), "reply_rejections") {
        let status = u16::try_from(case["status_code"].as_u64().unwrap()).unwrap();
        replies.push(answer(status, text(case, "body")));
    }
    for (status, code) in [
        (401, "device_token_expired"),
        (401, "revoked"),
        (401, "auth_failed"),
        (404, "removal_not_found"),
        (409, "removal_already_decided"),
        (409, "signature_invalid"),
        (409, SECRET),
    ] {
        replies.push(refusal(status, code).0);
    }
    let replies = &replies;
    join_all(KEYS.into_iter().flat_map(|key| {
        replies.iter().map(move |reply| async move {
            let service = prepared(key, [reply.clone()]).await;
            let run = remove(&service, key).await;
            let cause = ApprovalError::InvalidReply;
            let unconfirmed = Ok(OwnRemoval::Unconfirmed { cause });
            assert_eq!(run.result, unconfirmed, "{key:?} {reply:?}");
            assert_eq!(run.signed(key), 1);
            assert_repeated(&service, true, &format!("{key:?} {reply:?}"));
        })
    }))
    .await;
}

#[tokio::test]
async fn approvals_own_removal_without_a_challenge_signs_nothing() {
    let mut cases = vec![
        refusal(400, "invalid_request"),
        refusal(404, "removal_not_found"),
        refusal(413, "payload_too_large"),
        refusal(429, "rate_limited"),
        refusal(503, "approval_unavailable"),
        account_deleted(),
        (Reply::Lost, ApprovalError::Transport),
        (ok("cut o"), ApprovalError::InvalidReply),
    ];
    // Codes of other routes.
    for (status, code) in [
        (401, "revoked"),
        (401, "device_token_expired"),
        (401, "auth_failed"),
        (401, "approver_removed"),
        (403, "account_not_active"),
        (409, "approver_changed"),
        (409, "challenge_expired"),
        (429, "challenge_limit"),
    ] {
        cases.push((refusal(status, code).0, ApprovalError::InvalidReply));
    }
    for key in KEYS {
        for (reply, error) in &cases {
            let service = prepared(key, [ok(stored("removed"))]).await;
            service.set(CHALLENGE, [reply.clone()]);
            let run = remove(&service, key).await;
            assert_eq!(run.result, Err(error.clone()), "{key:?} {reply:?}");
            assert_eq!(run.signed(key), 0);
            assert_eq!(service.posts(), [CHALLENGE], "{key:?} {reply:?}");
        }
    }
}

/// The service's own texts, and the names in its views, reach neither the error nor its words.
#[tokio::test]
async fn approvals_own_removal_keeps_no_text_of_the_service() {
    let mut named = stored("pending");
    named["removal"]["device_name"] = json!(SECRET);
    let (expired, _) = refusal(409, "challenge_expired");
    let (unknown, _) = refusal(400, SECRET);
    join_all(
        [ok(named), expired, unknown]
            .into_iter()
            .map(|repeat| async move {
                let service = prepared(Key::Approval, [Reply::Lost, repeat]).await;
                let run = remove(&service, Key::Approval).await;
                let Ok(OwnRemoval::Unconfirmed { cause }) = run.result else {
                    panic!("{:?}", run.result);
                };
                let shown = format!("{cause:?} {cause}");
                for private in [SECRET, ACCOUNT, ID, &recorded_device().x25519.to_hex()] {
                    assert!(!shown.contains(private), "{shown}");
                }
            }),
    )
    .await;
}

#[tokio::test]
async fn approvals_own_removal_needs_the_registration_of_this_device() {
    let service = prepared(Key::Approval, [ok(stored("removed"))]).await;
    let client = own_client(&service);
    let edited = |edit: fn(&mut PhoneRegistration)| {
        let mut registration = own_registration();
        edit(&mut registration);
        registration
    };
    for (registration, expected) in [
        (
            edited(|key| key.account = OTHER_ID.into()),
            ApprovalError::AccountMismatch,
        ),
        (
            edited(|key| key.device_id = PHONE.into()),
            ApprovalError::AccountMismatch,
        ),
        (
            edited(|key| key.p256_pubkey_hex.truncate(20)),
            ApprovalError::InvalidRegistration,
        ),
    ] {
        let (device, person) = (Device::new(), Person::new());
        let approval = ApprovalKey {
            registration: &registration,
            signer: &person,
        };
        let result = guarded(client.remove_this_device(ACCOUNT, &device, Some(approval))).await;
        assert_eq!(result, Err(expected));
        assert_eq!((person.asked(), device.signed()), (0, 0));
    }
    assert!(service.take_requests().is_empty());

    // The right account and device, but the challenge is about another enrollment of it.
    for edit in [
        (|key| key.lifecycle_generation = "1".into()) as fn(&mut PhoneRegistration),
        |key| key.approval_generation = "4".into(),
        |key| key.phone_key_id = OTHER_ID.into(),
    ] {
        let (registration, person) = (edited(edit), Person::new());
        let approval = ApprovalKey {
            registration: &registration,
            signer: &person,
        };
        let device = Device::new();
        let result = guarded(client.remove_this_device(ACCOUNT, &device, Some(approval))).await;
        assert_eq!(result, Err(ApprovalError::ChallengeMismatch));
        assert_eq!(person.asked(), 0);
    }
}

#[tokio::test]
async fn approvals_own_removal_sends_only_a_good_signature() {
    let registration = own_registration();
    for (person, expected) in [
        (
            Person::returning(|_| Err(SignerError::Cancelled)),
            ApprovalError::Signer(SignerError::Cancelled),
        ),
        (
            Person::returning(|_| {
                let other = SigningKey::from_slice(&[9; 32]).unwrap();
                let signature: Signature = other.sign(b"something else");
                Ok(signature.to_der().as_bytes().to_vec())
            }),
            ApprovalError::WrongSignature,
        ),
    ] {
        let service = prepared(Key::Approval, [ok(stored("removed"))]).await;
        let approval = ApprovalKey {
            registration: &registration,
            signer: &person,
        };
        let client = own_client(&service);
        let device = Device::new();
        let result = guarded(client.remove_this_device(ACCOUNT, &device, Some(approval))).await;
        assert_eq!(result, Err(expected));
        assert_eq!((person.asked(), device.signed()), (1, 0));
        assert_eq!(service.posts(), [CHALLENGE]);
    }

    // A device key that signs with another key than it names.
    struct Mixed(DeviceKeypair, DeviceKeypair);
    impl CloudSigner for Mixed {
        fn public_key(&self) -> Result<[u8; 32], ProviderError> {
            CloudSigner::public_key(&self.0)
        }
        fn sign(&self, message: &[u8]) -> Result<[u8; 64], ProviderError> {
            CloudSigner::sign(&self.1, message)
        }
    }
    let service = prepared(Key::Device, [ok(stored("removed"))]).await;
    let mixed = Mixed(recorded_device().signer, DeviceKeypair::generate().unwrap());
    let client = own_client(&service);
    let result = guarded(client.remove_this_device(ACCOUNT, &mixed, None)).await;
    assert_eq!(result, Err(ApprovalError::DeviceKey));
    assert_eq!(service.posts(), [CHALLENGE]);
}

/// The person answers after the challenge ran out, or never.
#[tokio::test]
async fn approvals_own_removal_ends_when_the_challenge_runs_out() {
    let registration = own_registration();
    // One minute before the recorded expiry.
    let date = "Wed, 18 May 2033 03:32:20 GMT";
    for (sleeps, expected) in [
        (59, Ok(OwnRemoval::Removed)),
        (61, Err(ApprovalError::TooLate)),
    ] {
        let service = prepared(Key::Approval, [ok(stored("removed"))]).await;
        *service.date.lock().unwrap() = Some(date);
        let clock = Arc::new(HandClock::default());
        let signer = Slow {
            clock: clock.clone(),
            sleeps: Duration::from_secs(sleeps),
            asked: AtomicUsize::new(0),
            person: Person::new(),
        };
        let client =
            ApprovalClient::with_clock(&service.config, recorded_device().x25519, clock).unwrap();
        let approval = ApprovalKey {
            registration: &registration,
            signer: &signer,
        };
        let device = Device::new();
        let result = guarded(client.remove_this_device(ACCOUNT, &device, Some(approval))).await;
        let sent = 1 + usize::from(expected.is_ok());
        assert_eq!(result, expected);
        assert_eq!(signer.asked.load(Ordering::SeqCst), 1);
        assert_eq!(service.posts().len(), sent);
    }

    let service = prepared(Key::Approval, [ok(stored("removed"))]).await;
    *service.date.lock().unwrap() = Some("Wed, 18 May 2033 03:33:19 GMT");
    let closed = Arc::new(AtomicUsize::new(0));
    let signer = Silent(closed.clone());
    let approval = ApprovalKey {
        registration: &registration,
        signer: &signer,
    };
    let (client, device) = (own_client(&service), Device::new());
    let result = guarded(client.remove_this_device(ACCOUNT, &device, Some(approval))).await;
    assert_eq!(result, Err(ApprovalError::TooLate));
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert_eq!(service.posts(), [CHALLENGE]);
}

/// Says when its prompt is open, and never answers.
struct Open(tokio::sync::Notify);

#[async_trait::async_trait]
impl ApprovalSigner for Open {
    async fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.0.notify_one();
        std::future::pending().await
    }
}

#[tokio::test]
async fn approvals_own_removal_dropped_with_an_open_prompt_sends_nothing() {
    let service = prepared(Key::Approval, [ok(stored("removed"))]).await;
    let (registration, signer) = (own_registration(), Open(tokio::sync::Notify::new()));
    let approval = ApprovalKey {
        registration: &registration,
        signer: &signer,
    };
    let (client, device) = (own_client(&service), Device::new());
    tokio::select! {
        result = guarded(client.remove_this_device(ACCOUNT, &device, Some(approval))) => {
            panic!("ended too early: {result:?}")
        }
        () = signer.0.notified() => {}
    }
    tokio::time::sleep(ABSENCE).await;
    assert_eq!(service.posts(), [CHALLENGE]);
    assert_eq!(device.signed(), 0);
}
