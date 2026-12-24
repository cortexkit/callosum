//! Registering the approval key of an Android phone: what its certificates must
//! show, and what a refusal leaves behind.
use super::*;
use crate::{
    android_attest::tests::fixture::{self, Case},
    android_proof::tests::{
        approval_chain_with, list_json, passed, trust_test_chains, unlocked, ListAnswer,
        ScriptedList, APPROVAL_SEED, APPROVAL_SERIAL, OTHER_SERIAL,
    },
    android_proof::ProofState,
};
use fed_core::{pairing::ProofChallenge, time::now_ms};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
type Change = fn(&mut Case);

/// A phone whose Android proof is accepted, on a computer with a fresh copy of
/// Google's list.
pub(super) fn android(tag: &str) -> Fixture {
    let fixture = Fixture::new(tag);
    trust_test_chains(&fixture.store);
    list(&fixture, 0, OTHER_SERIAL);
    let state = fixture
        .store
        .android_record_for_test(fixture.phone, &passed(now_ms()));
    assert_eq!(state, ProofState::Accepted);
    fixture
}

pub(super) fn list(fixture: &Fixture, age_ms: u64, serial: &str) {
    fixture
        .store
        .android_put_list_for_test(now_ms() - age_ms, &[serial]);
}

pub(super) fn with_chain(key: &[u8], chain: &[Vec<u8>]) -> Value {
    let mut request = register(key);
    request["params"]["chain"] = chain
        .iter()
        .map(|certificate| URL_SAFE_NO_PAD.encode(certificate))
        .collect();
    request
}

/// What the genuine app sends for the key of `seed`, after `change`.
pub(super) fn request(fixture: &Fixture, seed: u8, change: impl FnOnce(&mut Case)) -> Value {
    let chain = approval_chain_with(fixture.phone, seed, change);
    with_chain(&public_key(seed), &chain)
}

pub(super) fn stored(fixture: &Fixture) -> Option<Vec<u8>> {
    let pairing = fixture.store.android_key_pairing(fixture.phone).unwrap()?;
    let key = fixture.store.consent_key(fixture.phone, &pairing).unwrap();
    key.map(|key| key.as_bytes().to_vec())
}

fn refusal(reason: &str) -> Value {
    json!({
        "code": "attestation_refused",
        "message": "the certificates of this approval key were refused",
        "detail": {"reason": reason},
    })
}

/// The changes to a genuine phone's certificates, and the reason for each.
fn refused_changes() -> [(&'static str, Change, &'static str); 9] {
    [
        ("unlocked", unlocked, "unlocked"),
        (
            "software_key",
            |case| case.key().keymint_level = fixture::SOFTWARE,
            "not_hardware",
        ),
        (
            "other_app",
            |case| {
                let app = fixture::application(&["io.example.other"], &[fixture::DIGEST]);
                fixture::put(&mut case.key().software, 709, app);
            },
            "other_app",
        ),
        (
            "other_phones_challenge",
            |case| {
                let other = PublicKey::from_hex(&"03".repeat(32)).unwrap();
                case.key().challenge = ProofChallenge::approval_key(&other).as_bytes().to_vec();
            },
            "invalid",
        ),
        (
            "release_proofs_challenge",
            |case| {
                // Of a connection whose handshake hash equals the phone's key.
                let same = PublicKey::from_hex(&"02".repeat(32)).unwrap();
                case.key().challenge = ProofChallenge::qr_pairing(same.as_bytes())
                    .as_bytes()
                    .to_vec();
            },
            "invalid",
        ),
        (
            "never_asks",
            |case| {
                fixture::remove(&mut case.key().hardware, 504);
                fixture::put(&mut case.key().hardware, 503, fixture::null());
            },
            "person_check",
        ),
        (
            "asks_only_in_software",
            |case| {
                let kinds = fixture::remove(&mut case.key().hardware, 504);
                fixture::put(&mut case.key().software, 504, kinds);
            },
            "person_check",
        ),
        (
            "asks_once_for_a_time_window",
            |case| fixture::put(&mut case.key().hardware, 505, fixture::integer(30)),
            "person_check",
        ),
        (
            "time_window_in_software",
            |case| fixture::put(&mut case.key().software, 505, fixture::integer(30)),
            "person_check",
        ),
    ]
}

/// Every refusal leaves the phone the key that it has, and a phone without one
/// gets none.
#[tokio::test]
async fn an_android_key_whose_certificates_fail_is_refused_and_replaces_nothing() {
    let fixture = android("android-refused");
    let notices = Arc::<Notices>::default();
    for before in [None, Some(public_key(1).to_vec())] {
        if before.is_some() {
            let first = request(&fixture, 1, |_| {});
            assert!(fixture.call(first, &notices).await.0);
        }
        for (name, change, reason) in refused_changes() {
            let changed = request(&fixture, APPROVAL_SEED, change);
            let answer = fixture.call(changed, &notices).await;
            assert_eq!(answer, (false, refusal(reason)), "{name}");
            assert_eq!(stored(&fixture), before, "{name}");
        }
        // The certificates are right, but for another key than the one sent.
        let chain = approval_chain_with(fixture.phone, APPROVAL_SEED, |_| {});
        let other_key = with_chain(&public_key(2), &chain);
        let answer = fixture.call(other_key, &notices).await;
        assert_eq!(answer, (false, refusal("invalid")));
        assert_eq!(stored(&fixture), before);
    }
    assert!(notices.posted.lock().unwrap().is_empty());

    // Unchanged, the same certificates are accepted.
    let genuine = request(&fixture, APPROVAL_SEED, |_| {});
    let (ok, reply) = fixture.call(genuine, &notices).await;
    assert_eq!((ok, &reply["state"]), (true, &json!("replaced")));
    assert_eq!(stored(&fixture), Some(public_key(APPROVAL_SEED).to_vec()));
    assert_eq!(notices.posted.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn only_an_android_phone_sends_certificates_and_it_must() {
    let notices = Arc::<Notices>::default();
    let fixture = android("android-members");
    let genuine = request(&fixture, APPROVAL_SEED, |_| {});
    let (ok, reply) = fixture.call(register(&public_key(1)), &notices).await;
    assert_eq!(
        (ok, &reply["code"]),
        (false, &json!("attestation_required"))
    );

    let text = genuine["params"]["chain"][0].clone();
    for chain in [
        json!([]),
        json!(null),
        json!("AA"),
        json!([1]),
        json!([format!("{}=", text.as_str().unwrap())]),
        json!(vec![text; 11]),
        json!(["A".repeat(16 * 1024)]),
    ] {
        let mut malformed = genuine.clone();
        malformed["params"]["chain"] = chain;
        let (ok, reply) = fixture.call(malformed, &notices).await;
        assert_eq!((ok, &reply["code"]), (false, &json!("consent_key_invalid")));
    }
    let mut more = genuine.clone();
    more["params"]["format"] = json!("android-key-attestation");
    let (ok, reply) = fixture.call(more, &notices).await;
    assert_eq!((ok, &reply["code"]), (false, &json!("consent_key_invalid")));
    assert_eq!(stored(&fixture), None);

    let iphone = Fixture::new("iphone-members");
    trust_test_chains(&iphone.store);
    let key = fed_core::app_attest::AttestedKey {
        public_key: [0x44; 65],
        counter: 0,
        environment: fed_core::app_attest::Environment::Production,
    };
    assert!(iphone
        .store
        .roster_set_attestation(iphone.phone, Some(&key))
        .unwrap());
    let (ok, reply) = iphone.call(genuine, &notices).await;
    assert_eq!((ok, &reply["code"]), (false, &json!("consent_key_invalid")));
    assert!(iphone.store.consent_key_owners().unwrap().is_empty());
    assert!(iphone.call(register(&public_key(1)), &notices).await.0);
}

/// The list is fetched if it's older than a day, and only for a key that passed
/// every other check. One line for each age of the stored copy.
#[tokio::test]
async fn an_android_key_needs_a_usable_copy_of_googles_list() {
    let good: ListAnswer = Some(Ok(list_json(&[OTHER_SERIAL])));
    let listed: ListAnswer = Some(Ok(list_json(&[APPROVAL_SERIAL])));
    let failing: ListAnswer = Some(Err("no network".into()));
    let unavailable = json!("attestation_unavailable");
    let refused = json!("attestation_refused");
    for (age_days, answer, fetches, code) in [
        (0, &listed, 0, None),
        (2, &good, 1, None),
        (2, &failing, 1, None),
        (2, &listed, 1, Some(&refused)),
        (8, &good, 1, None),
        (8, &failing, 1, Some(&unavailable)),
    ] {
        let case = format!("{age_days} days, {fetches} fetches, {code:?}");
        let fixture = android("android-list");
        let notices = Arc::<Notices>::default();
        assert!(
            fixture
                .call(
                    request(&fixture, 1, |case| {
                        case.chain[0].serial = vec![0x0b];
                    }),
                    &notices
                )
                .await
                .0
        );
        let before = stored(&fixture);
        list(&fixture, age_days * DAY_MS, OTHER_SERIAL);
        let source = ScriptedList::new([answer.clone()]);
        let proofs = fixture.store.management_signals.android_proofs();
        proofs.install_source(source.clone());

        let refused_anyway = request(&fixture, APPROVAL_SEED, unlocked);
        assert!(!fixture.call(refused_anyway, &notices).await.0);
        assert_eq!(source.fetches(), 0, "{case}: nothing for a refused key");
        let genuine = request(&fixture, APPROVAL_SEED, |_| {});
        let (ok, reply) = fixture.call(genuine, &notices).await;
        assert_eq!((ok, reply.get("code")), (code.is_none(), code), "{case}");
        assert_eq!(source.fetches(), fetches, "{case}");
        let expected = if ok {
            Some(public_key(APPROVAL_SEED).to_vec())
        } else {
            before
        };
        assert_eq!(stored(&fixture), expected, "{case}");
    }
}

/// A slow server costs the phone five seconds and no more.
#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_holds_the_registration_for_five_seconds() {
    let fixture = android("android-slow-list");
    list(&fixture, 8 * DAY_MS, OTHER_SERIAL);
    let source = ScriptedList::new([None]);
    let proofs = fixture.store.management_signals.android_proofs();
    proofs.install_source(source);
    let started = tokio::time::Instant::now();
    let notices = Arc::<Notices>::default();
    let genuine = request(&fixture, APPROVAL_SEED, |_| {});
    let (_, reply) = fixture.call(genuine, &notices).await;
    assert_eq!(reply["code"], "attestation_unavailable");
    let waited = started.elapsed();
    let expected = Duration::from_secs(5)..Duration::from_secs(6);
    assert!(expected.contains(&waited), "{waited:?}");
}

/// Compare the generated samples with the published ones, or write them to the
/// file that `WRITE_ANDROID_APPROVAL_KEY_VECTORS` names.
#[tokio::test]
async fn android_approval_key_vectors_match_production() {
    let fixture = android("android-vectors");
    let notices = Arc::<Notices>::default();
    let mut cases = Vec::new();
    let mut exchange = async |name: &str, request: Value| {
        let (_, mut reply) = fixture.call(request.clone(), &notices).await;
        if reply.get("fleet_since_ms").is_some() {
            normalize_fleet_time(&mut reply, 100);
        }
        cases.push(json!({"name": name, "request": request, "reply": reply}));
        reply
    };
    let genuine = |seed| request(&fixture, seed, |_| {});
    let state = |reply: Value| reply["state"].clone();
    assert_eq!(state(exchange("status_none", status()).await), "none");
    let first = genuine(APPROVAL_SEED);
    let reply = exchange("registered", first.clone()).await;
    assert_eq!(state(reply), "registered");
    let reply = exchange("same_key_again", first).await;
    assert_eq!(state(reply), "already_registered");
    let reply = exchange("replaced", genuine(0x33)).await;
    assert_eq!(state(reply), "replaced");
    let reply = exchange("no_chain", register(&public_key(0x34))).await;
    assert_eq!(reply["code"], "attestation_required");
    for (name, change, reason) in refused_changes() {
        let changed = request(&fixture, 0x34, change);
        let reply = exchange(&format!("refused_{name}"), changed).await;
        assert_eq!(reply["detail"]["reason"], reason);
    }
    let other_key = with_chain(
        &public_key(0x35),
        &approval_chain_with(fixture.phone, 0x34, |_| {}),
    );
    let reply = exchange("refused_chain_of_another_key", other_key).await;
    assert_eq!(reply["detail"]["reason"], "invalid");
    list(&fixture, 0, "b0b");
    let revoked = request(&fixture, 0x34, |case| {
        case.chain[0].serial = vec![0x0b, 0x0b]
    });
    let reply = exchange("refused_revoked", revoked).await;
    assert_eq!(reply["detail"]["reason"], "revoked");
    list(&fixture, 8 * DAY_MS, OTHER_SERIAL);
    let reply = exchange("no_list", genuine(0x34)).await;
    assert_eq!(reply["code"], "attestation_unavailable");
    let reply = exchange("status_after_the_refusals", status()).await;
    assert_eq!(reply["fingerprint"], key_fingerprint(&public_key(0x33)));

    let challenge = ProofChallenge::approval_key(&fixture.phone);
    let generated = json!({
        "version": 1,
        "computer": COMPUTER_HEX,
        "phone_static_key_hex": fixture.phone.to_hex(),
        "challenge": hex::encode(challenge.as_bytes()),
        "cases": cases,
    });
    let generated = serde_json::to_string_pretty(&generated).unwrap() + "\n";
    if let Some(output) = std::env::var_os("WRITE_ANDROID_APPROVAL_KEY_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/android-approval-key-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}
