//! Replay the phone-facing worker recordings, plus offline faults the recordings don't cover.

use cortexkit_fed_client::approvals::{
    ApprovalKey, LastApproverWarning, OtherRemoval, OtherRemovalRetry, OtherRemovalTarget,
    PreparedOtherRemoval, RemovalRoster, RemovalScope,
};
use fed_core::rdv::message::RegistryRow;

use super::*;

const CHALLENGE: &str = "/v1/device/removals/other/challenge";
const DECIDE: &str = "/v1/device/removals/other";
const PAIR: (&str, &str) = ("phone (off): challenge", "phone (off): decide");
const DESKTOP: (&str, &str) = ("phone: desktop app challenge", "phone: desktop app removal");
const HOST_MACHINE: &str = "01R0JWVT40GX5CK03A45C6M9CW";
const HOSTED_APP: &str = "e5cde2019dc0b3e464d3d8e12952426e0acca21beabd1e499fb0265bd1e9614d";
const CHALLENGE_EXPIRED: ApprovalError = ApprovalError::Refused(Refusal {
    code: "challenge_expired",
    status: 409,
    retry_after_s: None,
});

fn expired_reply() -> Reply {
    answer(409, json!({"error": "challenge_expired"}))
}

fn unconfirmed(outcome: OtherRemoval, expected: ApprovalError) -> OtherRemovalRetry {
    let OtherRemoval::Unconfirmed {
        cause,
        retry: Some(retry),
    } = outcome
    else {
        panic!("expected a retry handle, got {outcome:?}");
    };
    assert_eq!(cause, expected);
    retry
}

fn parse(body: &Value) -> Value {
    serde_json::from_str(text(body, "body")).unwrap()
}

fn registry_row(device_id: &str, ed: &str, platform: &str) -> RegistryRow {
    serde_json::from_value(json!({
        "x25519_pubkey_hex": device_id,
        "ed25519_pubkey_hex": ed,
        "name": "Selected computer",
        "platform": platform,
        "candidates": [],
        "last_seen_ms": "0",
        "online": false,
        "reenrolled_after_tombstone": false,
    }))
    .unwrap()
}

struct Sample {
    challenge: Value,
    signed: Value,
    target: OtherRemovalTarget,
    key: PhoneRegistration,
    token: String,
}

impl Sample {
    fn new((challenge, signed): (&str, &str)) -> Self {
        Self::from_recordings(removal_recording(challenge), removal_recording(signed))
    }

    fn hosted() -> Self {
        Self::hosted_pair(
            "phone asks to remove the computer",
            "phone removes the computer and its hosted app",
        )
    }

    fn hosted_pair(ask: &str, decide: &str) -> Self {
        let recordings: Value = serde_json::from_str(include_str!(
            "../../../../test-vectors/device-host-v1.1/routes.json"
        ))
        .unwrap();
        let case = |name: &str| {
            recordings["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == name)
                .unwrap_or_else(|| panic!("missing recording: {name}"))
                .clone()
        };
        Self::from_recordings(case(ask), case(decide))
    }

    fn from_recordings(challenge: Value, signed: Value) -> Self {
        let wire = parse(&challenge["reply"]);
        let row = registry_row(
            text(&wire, "target_device_id"),
            text(&wire, "ed25519_pubkey_hex"),
            text(&parse(&signed["reply"])["removal"], "platform"),
        );
        let target = OtherRemovalTarget::from_registry(text(&wire, "account"), &row).unwrap();
        let key = PhoneRegistration {
            account: text(&wire, "account").into(),
            lifecycle_generation: text(&wire, "lifecycle_generation").into(),
            device_id: text(&wire, "actor_device_id").into(),
            approval_generation: text(&wire, "actor_approval_generation").into(),
            phone_key_id: text(&wire, "actor_key_id").into(),
            // The recording does not provide the signer's private key. Use a local test key,
            // then verify what it signed against the recorded transcript.
            p256_pubkey_hex: Person::new().public().to_hex(),
        };
        let token = text(&challenge["request"]["headers"], "Authorization")
            .strip_prefix("Bearer ")
            .unwrap()
            .into();
        Self {
            challenge,
            signed,
            target,
            key,
            token,
        }
    }

    fn client(&self, service: &Service) -> ApprovalClient {
        ApprovalClient::new(
            &service.config,
            PublicKey::from_hex(&self.key.device_id).unwrap(),
        )
        .unwrap()
    }

    async fn prepare(&self, client: &ApprovalClient) -> PreparedOtherRemoval {
        guarded(client.prepare_other_removal(&self.token, &self.key, self.target.clone()))
            .await
            .unwrap()
    }

    async fn confirm(
        &self,
        client: &ApprovalClient,
        prepared: PreparedOtherRemoval,
        person: &Person,
    ) -> Result<OtherRemoval, ApprovalError> {
        guarded(client.confirm_other_removal(
            &self.token,
            ApprovalKey {
                registration: &self.key,
                signer: person,
            },
            prepared,
        ))
        .await
    }

    fn assert_wire(&self, service: &Service, attempts: usize, person: &Person) {
        let sent = service.take_requests();
        assert_eq!(sent.len(), attempts + 1);
        assert_eq!(
            sent[0],
            (
                CHALLENGE.into(),
                text(&self.challenge["request"], "body").into()
            )
        );
        for request in &sent[1..] {
            assert_eq!(request, &sent[1]);
            assert_eq!(request.0, DECIDE);
        }
        let wire = parse(&self.challenge["reply"]);
        let signed = serde_json::from_str::<Value>(&sent[1].1).unwrap();
        assert_eq!(signed.as_object().unwrap().len(), 2);
        assert_eq!(
            signed["challenge_id"],
            parse(&self.signed["request"])["challenge_id"]
        );
        person
            .public()
            .verify(
                text(&wire, "transcript").as_bytes(),
                &text(&signed, "signature").parse().unwrap(),
            )
            .unwrap();
        let auth = format!(
            "authorization: bearer {}\r\n",
            self.token.to_ascii_lowercase()
        );
        for head in service.heads.lock().unwrap().iter() {
            assert!(head.contains(&auth));
            assert!(!head.contains("ck-step-up:"));
        }
        assert_eq!(person.asked(), 1);
    }
}

#[tokio::test]
async fn approvals_other_removal_replays_phone_recordings() {
    let machine = "01R0JWVT40GXFS8PZKJ2D6G0YZ";
    for (sample, scope, machine_id, linked_id, lose_reply) in [
        (
            Sample::new(PAIR),
            RemovalScope::Account,
            Some(machine),
            None,
            false,
        ),
        (
            Sample::new(("phone (enforced): challenge", "phone (enforced): decide")),
            RemovalScope::Account,
            Some(machine),
            None,
            true,
        ),
        (Sample::new(DESKTOP), RemovalScope::Entry, None, None, false),
        (
            Sample::hosted(),
            RemovalScope::Account,
            Some(HOST_MACHINE),
            Some(HOSTED_APP),
            false,
        ),
    ] {
        let service = Service::new().await;
        service.set(CHALLENGE, [recorded_removal_reply(&sample.challenge)]);
        let reply = recorded_removal_reply(&sample.signed);
        service.set(
            DECIDE,
            if lose_reply {
                vec![Reply::Lost, reply]
            } else {
                vec![reply]
            },
        );
        let (client, person) = (sample.client(&service), Person::new());
        let prepared = sample.prepare(&client).await;
        assert_eq!(
            prepared.last_approver_warning(),
            LastApproverWarning::NothingSaid
        );
        assert_eq!(prepared.expires_at_ms(), 1_924_779_900_000);
        assert_eq!(prepared.target(), &sample.target);
        assert_eq!(prepared.scope(), scope);
        let entries = prepared.entries().to_vec();
        let mut expected = vec![(RemovalRoster::Rendezvous, sample.target.device_id())];
        expected.extend(machine_id.map(|id| (RemovalRoster::Machine, id)));
        expected.extend(linked_id.map(|id| (RemovalRoster::Rendezvous, id)));
        assert_eq!(
            entries
                .iter()
                .map(|entry| (entry.roster(), entry.device_id()))
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(service.posts(), [CHALLENGE]);
        assert_eq!(person.asked(), 0);

        let OtherRemoval::Removed(result) =
            sample.confirm(&client, prepared, &person).await.unwrap()
        else {
            panic!("retiring must be a final decision");
        };
        assert_eq!(result.removal.state, "retiring");
        assert_eq!(result.scope, scope);
        assert_eq!(result.entries, entries);
        sample.assert_wire(&service, if lose_reply { 2 } else { 1 }, &person);
    }
}

#[tokio::test]
async fn approvals_other_removal_does_not_prepare_mismatched_target_or_metadata() {
    let service = Service::new().await;
    let sample = Sample::new(PAIR);
    let client = sample.client(&service);
    for (field, edit) in [
        ("account", ACCOUNT),
        ("target_device_id", PHONE),
        ("x25519_pubkey_hex", PHONE),
        ("ed25519_pubkey_hex", PHONE),
        ("target_approval_fingerprint", PHONE),
        ("actor_key_id", ID),
        ("actor_device_id", PHONE),
        ("actor_roster", "machine"),
        ("actor_approval_generation", "2"),
        ("lifecycle_generation", "2"),
        ("removal_version", "2"),
        ("action", "cancel"),
        ("kind", "rotate-token"),
        ("nonce", "wrong-length"),
        ("transcript", "wrong-transcript"),
    ] {
        let mut changed = sample.challenge.clone();
        let mut body = parse(&changed["reply"]);
        body[field] = json!(edit);
        changed["reply"]["body"] = json!(body.to_string());
        service.set(CHALLENGE, [recorded_removal_reply(&changed)]);
        let result = guarded(client.prepare_other_removal(
            &sample.token,
            &sample.key,
            sample.target.clone(),
        ))
        .await;
        assert_eq!(
            result.err(),
            Some(ApprovalError::ChallengeMismatch),
            "{field}"
        );
    }
    for (field, edit) in [
        ("ck-removal-scope", None),
        ("ck-removal-scope", Some("entry")),
        ("ck-removal-scope", Some("unknown")),
        ("ck-removal-entries", None),
        (
            "ck-removal-entries",
            Some("machine:01R0JWVT40GXFS8PZKJ2D6G0YZ"),
        ),
        ("ck-last-approver", Some("false")),
        ("ck-last-approver", Some("true, true")),
    ] {
        let mut changed = sample.challenge.clone();
        let headers = changed["reply"]["headers"].as_object_mut().unwrap();
        if let Some(edit) = edit {
            headers.insert(field.into(), json!(edit));
        } else {
            headers.remove(field);
        }
        service.set(CHALLENGE, [recorded_removal_reply(&changed)]);
        let result = guarded(client.prepare_other_removal(
            &sample.token,
            &sample.key,
            sample.target.clone(),
        ))
        .await;
        assert_eq!(
            result.err(),
            Some(ApprovalError::InvalidReply),
            "{field}: {edit:?}"
        );
    }
    let mut warned = sample.challenge.clone();
    warned["reply"]["headers"]["ck-last-approver"] = json!("true");
    service.set(CHALLENGE, [recorded_removal_reply(&warned)]);
    assert_eq!(
        sample.prepare(&client).await.last_approver_warning(),
        LastApproverWarning::Warned
    );

    let target = format!("rendezvous:{}", sample.target.device_id());
    let actor = format!("rendezvous:{}", sample.key.device_id);
    let machine = format!("machine:{HOST_MACHINE}");
    let first_id = "2a".repeat(32);
    let second_id = "3b".repeat(32);
    let first = format!("rendezvous:{first_id}");
    let second = format!("rendezvous:{second_id}");
    let preview = |scope: &str, entries: String| {
        let mut reply = sample.challenge.clone();
        reply["reply"]["headers"]["ck-removal-scope"] = json!(scope);
        reply["reply"]["headers"]["ck-removal-entries"] = json!(entries);
        service.set(CHALLENGE, [recorded_removal_reply(&reply)]);
    };

    preview("entry", format!("{target}, {first}, {second}"));
    let prepared = sample.prepare(&client).await;
    assert_eq!(prepared.scope(), RemovalScope::Entry);
    assert_eq!(
        prepared
            .entries()
            .iter()
            .map(|entry| (entry.roster(), entry.device_id()))
            .collect::<Vec<_>>(),
        [
            (RemovalRoster::Rendezvous, sample.target.device_id()),
            (RemovalRoster::Rendezvous, &first_id),
            (RemovalRoster::Rendezvous, &second_id),
        ]
    );
    for (name, scope, rows) in [
        (
            "target not first",
            "entry",
            format!("{first}, {target}, {second}"),
        ),
        (
            "linked IDs not sorted",
            "entry",
            format!("{target}, {second}, {first}"),
        ),
        (
            "duplicate target",
            "entry",
            format!("{target}, {first}, {target}"),
        ),
        (
            "duplicate linked ID",
            "entry",
            format!("{target}, {first}, {first}"),
        ),
        (
            "actor included",
            "entry",
            format!("{target}, {first}, {actor}"),
        ),
        (
            "machine in entry scope",
            "entry",
            format!("{target}, {machine}, {first}, {second}"),
        ),
        (
            "account machine missing",
            "account",
            format!("{target}, {first}, {second}"),
        ),
        (
            "account machine too late",
            "account",
            format!("{target}, {first}, {machine}, {second}"),
        ),
        (
            "second machine",
            "account",
            format!("{target}, {machine}, {first}, {machine}"),
        ),
        (
            "lowercase ULID",
            "account",
            format!("{target}, {}, {first}", machine.to_ascii_lowercase()),
        ),
        (
            "uppercase rendezvous ID",
            "entry",
            format!(
                "{target}, rendezvous:{}, {second}",
                first_id.to_ascii_uppercase()
            ),
        ),
        (
            "short rendezvous ID",
            "entry",
            format!("{target}, rendezvous:2a, {second}"),
        ),
    ] {
        preview(scope, rows);
        let result = guarded(client.prepare_other_removal(
            &sample.token,
            &sample.key,
            sample.target.clone(),
        ))
        .await;
        assert_eq!(result.err(), Some(ApprovalError::InvalidReply), "{name}");
    }

    let linked: Vec<_> = (2..=51)
        .map(|id| format!("rendezvous:{id:02x}{:062x}", 0))
        .collect();
    for (scope, prefix, machine_count) in [
        ("entry", target.clone(), 0),
        ("account", format!("{target}, {machine}"), 1),
    ] {
        preview(scope, format!("{prefix}, {}", linked[..49].join(", ")));
        assert_eq!(
            sample.prepare(&client).await.entries().len(),
            50 + machine_count
        );
        preview(scope, format!("{prefix}, {}", linked.join(", ")));
        let result = guarded(client.prepare_other_removal(
            &sample.token,
            &sample.key,
            sample.target.clone(),
        ))
        .await;
        assert_eq!(
            result.err(),
            Some(ApprovalError::InvalidReply),
            "{scope} with 51 rendezvous entries"
        );
    }
    assert!(service.posts().iter().all(|path| path == CHALLENGE));
}

#[tokio::test]
async fn approvals_other_removal_checks_local_target_registration_and_review_budget() {
    let service = Service::new().await;
    let sample = Sample::new(PAIR);
    let clock = Arc::new(HandClock::default());
    let device = PublicKey::from_hex(&sample.key.device_id).unwrap();
    let client = ApprovalClient::with_clock(&service.config, device, clock.clone()).unwrap();
    let person = Person::new();
    let account = sample.target.account();
    let row = |device, platform| registry_row(device, sample.target.ed25519_pubkey_hex(), platform);
    for platform in ["ios", "android"] {
        let converted =
            OtherRemovalTarget::from_registry(account, &row(sample.target.device_id(), platform));
        assert_eq!(
            converted.err(),
            Some(ApprovalError::UnsupportedRemovalTarget)
        );
    }
    let other_account =
        OtherRemovalTarget::from_registry(ACCOUNT, &row(sample.target.device_id(), "macos"))
            .unwrap();
    let own_row =
        OtherRemovalTarget::from_registry(account, &row(&sample.key.device_id, "macos")).unwrap();
    for (token, target, expected) in [
        (
            "not-a-token",
            sample.target.clone(),
            ApprovalError::WrongCredential,
        ),
        (&sample.token, other_account, ApprovalError::AccountMismatch),
        (&sample.token, own_row, ApprovalError::RemovalIsSelf),
    ] {
        let result = guarded(client.prepare_other_removal(token, &sample.key, target)).await;
        assert_eq!(result.err(), Some(expected));
    }
    assert!(service.posts().is_empty());

    service.set(CHALLENGE, [recorded_removal_reply(&sample.challenge)]);
    let other_client = sample.client(&service);
    let mut changed_key = sample.key.clone();
    changed_key.approval_generation = "2".into();
    let new_token = token_in(account, &sample.key.device_id);
    for (confirming, key, token, expected) in [
        (
            &other_client,
            &sample.key,
            &sample.token,
            ApprovalError::PreparedRemovalMismatch,
        ),
        (
            &client,
            &changed_key,
            &sample.token,
            ApprovalError::PreparedRemovalMismatch,
        ),
        (
            &client,
            &sample.key,
            &new_token,
            ApprovalError::WrongCredential,
        ),
    ] {
        let prepared = sample.prepare(&client).await;
        let result = guarded(confirming.confirm_other_removal(
            token,
            ApprovalKey {
                registration: key,
                signer: &person,
            },
            prepared,
        ))
        .await;
        assert_eq!(result.err(), Some(expected));
    }

    // A 300-second review expires even when the response had no Date.
    let prepared = sample.prepare(&client).await;
    clock.sleep_for(Duration::from_secs(300));
    assert_eq!(
        sample.confirm(&client, prepared, &person).await.err(),
        Some(ApprovalError::TooLate)
    );
    *service.date.lock().unwrap() = Some("Wed, 18 May 2033 03:33:19 GMT");
    let result =
        guarded(client.prepare_other_removal(&sample.token, &sample.key, sample.target.clone()))
            .await;
    assert_eq!(result.err(), Some(ApprovalError::TooLate));
    assert_eq!(person.asked(), 0);
    assert!(service.posts().iter().all(|path| path == CHALLENGE));
}

#[tokio::test]
async fn approvals_other_removal_reads_recorded_refusals() {
    let service = Service::new().await;
    let sample = Sample::new(PAIR);
    let phone_without_key = removal_recording("phone: no registered action key");
    for (name, status, code, retry_after_s) in [
        (
            "phone: another phone not allowed",
            403,
            "target_not_allowed",
            None,
        ),
        (
            "phone: no registered action key",
            403,
            "action_key_required",
            None,
        ),
        ("phone: target already gone", 404, "target_not_found", None),
        ("device feature off", 404, "removal_not_found", None),
        (
            "phone: eleventh hour challenge",
            429,
            "rate_limited",
            Some(3600),
        ),
    ] {
        let recording = removal_recording(name);
        let request = &recording["request"];
        let body = parse(request);
        let auth = text(&request["headers"], "Authorization");
        let token = auth.strip_prefix("Bearer ").unwrap();
        let mut key = sample.key.clone();
        if recording == phone_without_key {
            key.device_id = crate::control::wire::decode_device_token_claims(token)
                .unwrap()
                .x25519_pubkey_hex;
        }
        let device = PublicKey::from_hex(&key.device_id).unwrap();
        let client = ApprovalClient::new(&service.config, device).unwrap();
        // A stale row or registration can pass the client's local checks. The server still
        // refuses the operation based on its current roster and registered key.
        let row = registry_row(
            text(&body, "target_device_id"),
            sample.target.ed25519_pubkey_hex(),
            "macos",
        );
        let target = OtherRemovalTarget::from_registry(&key.account, &row).unwrap();
        service.set(CHALLENGE, [recorded_removal_reply(&recording)]);
        let result = guarded(client.prepare_other_removal(token, &key, target)).await;
        assert_eq!(
            result.err(),
            Some(ApprovalError::Refused(Refusal {
                status,
                code,
                retry_after_s
            })),
            "{name}"
        );
        assert_eq!(
            service.take_requests(),
            [(CHALLENGE.into(), text(request, "body").into())]
        );
    }

    service.set(CHALLENGE, [answer(409, json!({"error": "removal_self"}))]);
    let client = sample.client(&service);
    let result =
        guarded(client.prepare_other_removal(&sample.token, &sample.key, sample.target.clone()))
            .await;
    assert_eq!(
        result.err(),
        Some(ApprovalError::Refused(Refusal {
            code: "removal_self",
            status: 409,
            retry_after_s: None,
        }))
    );
    assert_eq!(service.posts(), [CHALLENGE]);
}

#[tokio::test]
async fn approvals_other_removal_never_confirms_an_inconsistent_signed_reply() {
    let sample = Sample::hosted();
    let changed = recorded_removal_reply(&removal_recording("ck account: removal_changed"));
    let service = Service::new().await;
    service.set(CHALLENGE, [recorded_removal_reply(&sample.challenge)]);
    let client = sample.client(&service);
    for (status, code, reply) in [
        (409, "removal_changed", changed),
        (
            409,
            "removal_self",
            answer(409, json!({"error": "removal_self"})),
        ),
        (
            404,
            "removal_not_found",
            answer(404, json!({"error": "removal_not_found"})),
        ),
    ] {
        service.set(DECIDE, [reply]);
        let person = Person::new();
        let prepared = sample.prepare(&client).await;
        assert_eq!(
            sample.confirm(&client, prepared, &person).await.err(),
            Some(ApprovalError::Refused(Refusal {
                code,
                status,
                retry_after_s: None,
            }))
        );
        sample.assert_wire(&service, 1, &person);
    }

    let hosted = parse(&sample.signed["reply"]);
    let desktop = parse(&Sample::new(DESKTOP).signed["reply"]);
    let mut reversed = hosted.clone();
    reversed["entries"].as_array_mut().unwrap().reverse();
    let mut missing_app = hosted.clone();
    missing_app["entries"].as_array_mut().unwrap().pop();
    let mut different_app = hosted.clone();
    different_app["entries"][2]["device_id"] = json!("2a".repeat(32));
    let mut different_scope = hosted.clone();
    different_scope["scope"] = desktop["scope"].clone();
    let mut other_platform = hosted.clone();
    other_platform["removal"]["platform"] = json!("ios");
    let mut undecided = hosted;
    undecided["removal"]["state"] = json!("pending");

    join_all(
        [
            reversed,
            missing_app,
            different_app,
            different_scope,
            other_platform,
            undecided,
            desktop,
        ]
        .map(|invalid| async {
            let service = Service::new().await;
            service.set(CHALLENGE, [recorded_removal_reply(&sample.challenge)]);
            service.set(DECIDE, [ok(invalid), expired_reply()]);
            let client = sample.client(&service);
            let person = Person::new();
            let prepared = sample.prepare(&client).await;
            let _retry = unconfirmed(
                sample.confirm(&client, prepared, &person).await.unwrap(),
                CHALLENGE_EXPIRED,
            );
            sample.assert_wire(&service, 2, &person);
        }),
    )
    .await;
}

#[tokio::test]
async fn approvals_other_removal_replays_linked_apps_in_both_scopes() {
    for (description, scope, count) in [
        (
            "the standalone computer and its hosted app",
            RemovalScope::Entry,
            2,
        ),
        (
            "the paired computer and its two hosted apps",
            RemovalScope::Account,
            4,
        ),
    ] {
        let sample = Sample::hosted_pair(
            &format!("phone asks to remove {description}"),
            &format!("phone removes {description}"),
        );
        let service = Service::new().await;
        service.set(CHALLENGE, [recorded_removal_reply(&sample.challenge)]);
        service.set(DECIDE, [recorded_removal_reply(&sample.signed)]);
        let (client, person) = (sample.client(&service), Person::new());
        let prepared = sample.prepare(&client).await;
        assert_eq!(prepared.scope(), scope);
        let reviewed = prepared.entries().to_vec();
        assert_eq!(reviewed.len(), count);
        assert_eq!(person.asked(), 0);
        let OtherRemoval::Removed(result) =
            sample.confirm(&client, prepared, &person).await.unwrap()
        else {
            panic!("expected a final removal decision");
        };
        assert_eq!(result.entries, reviewed);
        assert_eq!(result.scope, scope);
        assert_eq!(result.removal.state, "retiring");
        sample.assert_wire(&service, 1, &person);
    }
}

#[tokio::test]
async fn approvals_other_removal_retries_identical_signed_decision_only_on_request() {
    let sample = Sample::new(PAIR);
    let service = Service::new().await;
    service.set(CHALLENGE, [recorded_removal_reply(&sample.challenge)]);
    service.set(DECIDE, [Reply::Lost, expired_reply()]);
    let client = sample.client(&service);
    let person = Person::new();
    let prepared = sample.prepare(&client).await;
    let reviewed = prepared.entries().to_vec();
    let outcome = sample.confirm(&client, prepared, &person).await.unwrap();
    // Even challenge_expired can't settle a removal whose first answer was lost.
    let logged = format!("{outcome:?}");
    let mut retry = unconfirmed(outcome, CHALLENGE_EXPIRED);
    let signed = service.seen.lock().unwrap()[1].clone();
    let proof: Value = serde_json::from_str(&signed.1).unwrap();
    for private in [
        sample.token.as_str(),
        sample.key.p256_pubkey_hex.as_str(),
        text(&proof, "signature"),
        text(&proof, "challenge_id"),
    ] {
        assert!(!logged.contains(private));
    }
    assert_eq!(format!("{retry:?}"), "OtherRemovalRetry(..)");
    sample.assert_wire(&service, 2, &person);

    let wrong_origin = Service::new().await;
    let renewed = token_in(&sample.key.account, &sample.key.device_id);
    assert_ne!(renewed, sample.token);
    let wrong_account = token_in(ACCOUNT, &sample.key.device_id);
    let wrong_device = token_in(&sample.key.account, PHONE);
    let other_client = sample.client(&service);
    let other_origin_client = sample.client(&wrong_origin);
    let mut changed_generation = sample.key.clone();
    changed_generation.approval_generation = "2".into();
    let mut changed_key = sample.key.clone();
    changed_key.phone_key_id = ID.into();
    for (client, token, key, expected) in [
        (
            &other_client,
            renewed.as_str(),
            &sample.key,
            ApprovalError::OtherRemovalRetryMismatch,
        ),
        (
            &other_origin_client,
            renewed.as_str(),
            &sample.key,
            ApprovalError::OtherRemovalRetryMismatch,
        ),
        (
            &client,
            renewed.as_str(),
            &changed_generation,
            ApprovalError::OtherRemovalRetryMismatch,
        ),
        (
            &client,
            renewed.as_str(),
            &changed_key,
            ApprovalError::OtherRemovalRetryMismatch,
        ),
        (
            &client,
            wrong_account.as_str(),
            &sample.key,
            ApprovalError::AccountMismatch,
        ),
        (
            &client,
            wrong_device.as_str(),
            &sample.key,
            ApprovalError::WrongCredential,
        ),
        (
            &client,
            "not-a-token",
            &sample.key,
            ApprovalError::WrongCredential,
        ),
    ] {
        retry = unconfirmed(
            guarded(client.retry_other_removal(token, key, retry)).await,
            expected,
        );
        assert!(service.take_requests().is_empty());
        assert!(wrong_origin.take_requests().is_empty());
    }

    let mut mismatched = parse(&sample.signed["reply"]);
    mismatched["entries"][1]["device_id"] = json!(ID);
    for (reply, expected) in [
        (Reply::Lost, ApprovalError::Transport),
        (expired_reply(), CHALLENGE_EXPIRED),
        (ok("not-json"), ApprovalError::InvalidReply),
        (ok(mismatched), ApprovalError::InvalidReply),
        (answer(401, REVOKED), ApprovalError::RenewToken),
    ] {
        service.set(DECIDE, [reply]);
        retry = unconfirmed(
            guarded(client.retry_other_removal(&sample.token, &sample.key, retry)).await,
            expected,
        );
        assert_eq!(
            service.take_requests().as_slice(),
            std::slice::from_ref(&signed)
        );
    }

    service.set(DECIDE, [recorded_removal_reply(&sample.signed)]);
    let outcome = guarded(client.retry_other_removal(&renewed, &sample.key, retry)).await;
    let OtherRemoval::Removed(result) = outcome else {
        panic!("the matching stored decision must settle the removal: {outcome:?}");
    };
    assert_eq!(result.entries, reviewed);
    assert_eq!(service.take_requests(), [signed]);
    let heads = service.heads.lock().unwrap();
    let auth = format!("authorization: bearer {}\r\n", renewed.to_ascii_lowercase());
    assert!(heads.last().unwrap().contains(&auth));
    let old_auth = format!(
        "authorization: bearer {}\r\n",
        sample.token.to_ascii_lowercase()
    );
    assert!(!heads.last().unwrap().contains(&old_auth));
    assert_eq!(person.asked(), 1);
}

#[tokio::test]
async fn approvals_other_removal_retry_expires_on_the_sleep_clock_without_extension() {
    let sample = Sample::new(PAIR);
    let service = Service::new().await;
    service.set(CHALLENGE, [recorded_removal_reply(&sample.challenge)]);
    service.set(DECIDE, [Reply::Lost, expired_reply()]);
    let clock = Arc::new(HandClock::default());
    let device = PublicKey::from_hex(&sample.key.device_id).unwrap();
    let client = ApprovalClient::with_clock(&service.config, device, clock.clone()).unwrap();
    let signing_delay = Duration::from_secs(25);
    let in_signer = clock.clone();
    let person = Person::returning(move |signature| {
        // The hardware can finish signing before the app gets the signature back.
        in_signer.sleep_for(signing_delay);
        Ok(signature.to_der().as_bytes().to_vec())
    });
    let prepared = sample.prepare(&client).await;
    let retry = unconfirmed(
        sample.confirm(&client, prepared, &person).await.unwrap(),
        CHALLENGE_EXPIRED,
    );

    let step = Duration::from_millis(1);
    clock.sleep_for(Duration::from_secs(86_400) - signing_delay - step);
    let retry = unconfirmed(
        guarded(client.retry_other_removal(&sample.token, &sample.key, retry)).await,
        CHALLENGE_EXPIRED,
    );
    sample.assert_wire(&service, 3, &person);

    service.set(DECIDE, [recorded_removal_reply(&sample.signed)]);
    clock.sleep_for(step);
    let expired = guarded(client.retry_other_removal(&sample.token, &sample.key, retry)).await;
    assert!(matches!(
        expired,
        OtherRemoval::Unconfirmed {
            cause: ApprovalError::OtherRemovalRetryExpired,
            retry: None,
        }
    ));
    assert!(service.take_requests().is_empty());
    assert_eq!(person.asked(), 1);
}
