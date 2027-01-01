//! The operations of a device's second key, for each kind of device, and the
//! places that must not take it for the first one.
use super::{
    android::{android, list, request as first_key_request, stored, with_chain},
    *,
};
use crate::{
    android_attest::fixture as chains,
    android_proof::fixture::{
        approval_chain_with, tap_chain_with, unlocked, APPROVAL_SEED, OTHER_SERIAL,
    },
    approval_public_key::{fixture as rsa, ApprovalKey},
    store::{RemotePairPermission, TapKeyRefusal, TapKeyRegistration},
    tap_key::{
        fixture::{params, public_key as point, sign, signed},
        handle, LOCAL_REGISTER, LOCAL_STATUS, PEER_OPERATIONS, REGISTER, STATUS,
    },
};
use fed_core::{pairing::ProofChallenge, time::now_ms};
use subc_client_rs::HandlerOutcome;
use tokio_util::sync::CancellationToken;

const TAP: u8 = 0x71;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn tap_register(params: Value) -> Value {
    json!({"method": REGISTER, "params": params})
}

fn tap_status() -> Value {
    json!({"method": STATUS, "params": {}})
}

/// The registration of the second key `tap` for the P-256 first key `first`.
fn by_p256(first: u8, tap: u8) -> Value {
    tap_register(params(&point(first), tap, |bytes| sign(first, bytes)))
}

/// The same from a device that knows only the public half of `tap`. All that it
/// can sign with is its own key.
fn without_holding(first: u8, tap: u8) -> Value {
    let mut request = by_p256(first, tap);
    request["params"]["tap_key_signature"] = request["params"]["signature"].clone();
    request
}

fn rsa_params(tap: u8) -> Value {
    params(rsa::SPKI, tap, |bytes| rsa::sign(bytes, false).to_vec())
}

/// Any paired device's call, where `Fixture::call` is only for its phone.
async fn call(fixture: &Fixture, peer: PublicKey, body: Value) -> (bool, Value) {
    let counter = fixture.store.roster_ceremony_counter(peer).unwrap();
    let outcome = fixture
        .keys
        .serve(
            peer,
            counter.map(|counter| counter.try_into().unwrap()),
            "Test device",
            &serde_json::to_vec(&body).unwrap(),
            Arc::<Notices>::default(),
            None,
        )
        .await;
    match outcome {
        DispatchOutcome::Response { body, .. } => (true, serde_json::from_slice(&body).unwrap()),
        DispatchOutcome::ModuleError(body) => (false, serde_json::from_slice(&body).unwrap()),
        other => panic!("unexpected outcome {other:?}"),
    }
}

/// The desktop app's call on this computer, or that of another local caller.
async fn local_call(fixture: &Fixture, is_app: bool, body: &Value) -> (bool, Value) {
    let route = is_app.then(CancellationToken::new);
    let store = Arc::clone(&fixture.store);
    match handle(store, route, CancellationToken::new(), body).await {
        HandlerOutcome::Response(body) => (true, serde_json::from_slice(&body).unwrap()),
        HandlerOutcome::Error { code, message } => {
            (false, json!({"code": code, "message": message}))
        }
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => (
            false,
            json!({"code": code, "message": message, "detail": detail}),
        ),
        other => panic!("{other:?}"),
    }
}

fn pair_as(fixture: &Fixture, peer: PublicKey, class: &str) {
    let path = fixture.root.join("store.db");
    rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, i64::MAX as u64, None).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, class).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}

/// A paired desktop app, and a computer that may vouch for its key.
fn app_and_voucher(fixture: &Fixture) -> (PublicKey, PublicKey) {
    let app = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    let voucher = PublicKey::from_hex(&"04".repeat(32)).unwrap();
    pair_as(fixture, app, "app");
    pair_as(fixture, voucher, "computer");
    let permission = fixture.store.remote_pair_permission(voucher);
    let (generation, expected) = permission.unwrap().unwrap();
    let allowed = RemotePairPermission {
        phone: false,
        app: true,
        computer: false,
        one_app: false,
    };
    assert!(fixture
        .store
        .remote_pair_permission_set(voucher, generation, expected, allowed)
        .unwrap());
    (app, voucher)
}

fn vouch(
    fixture: &Fixture,
    app: PublicKey,
    voucher: PublicKey,
    key: &[u8],
) -> fed_core::approval_key::Outcome {
    let permission = fixture.store.remote_pair_permission(voucher);
    let (generation, _) = permission.unwrap().unwrap();
    fixture
        .store
        .approval_key_vouch(
            voucher,
            generation,
            [1; 16],
            *app.as_bytes(),
            ApprovalKey::parse(key).as_ref(),
            || true,
        )
        .unwrap()
        .unwrap()
}

fn register_local(fixture: &Fixture, key: &[u8]) {
    let expected = fixture.store.local_approval_key().unwrap();
    let key = ApprovalKey::parse(key).unwrap();
    fixture
        .store
        .local_approval_key_register(expected, key, now_ms, || true)
        .unwrap()
        .unwrap();
}

/// The vault can hold both keys of this computer's own app. What it answers goes
/// into the registration unchanged.
#[tokio::test]
async fn the_vaults_second_key_registers_with_what_the_vault_answers() {
    let samples: Value = serde_json::from_str(include_str!(
        "../../fed-module/tests/fixtures/claustrum-approver-tap-key-v1/samples.json"
    ))
    .unwrap();
    let answer = |name: &str| -> Value {
        let cases = samples["cases"].as_array().unwrap();
        let case = cases.iter().find(|case| case["case"] == name).unwrap();
        case["body"]["result"].clone()
    };
    let first = samples["approval_public_key_b64url"].as_str().unwrap();
    let made = answer("status-with-both-keys");
    for signature in [
        &answer("first-key-signs-the-statement")["signature_b64url"],
        &answer("first-key-signs-a-card-and-the-statement")["tap_signature_b64url"],
    ] {
        let fixture = Fixture::new("tap-vault");
        register_local(&fixture, &URL_SAFE_NO_PAD.decode(first).unwrap());
        let request = json!({"method": LOCAL_REGISTER, "params": {
            "statement": made["statement_b64url"],
            "signature": signature,
            "tap_key_signature": made["tap_key_signature_b64url"],
        }});
        let (ok, reply) = local_call(&fixture, true, &request).await;
        assert!(ok, "{reply}");
        assert_eq!(reply["fingerprint"], samples["tap_key_fingerprint"]);
    }
}

fn refused(reason: &str) -> Value {
    json!({"code": "tap_key_refused", "reason": reason})
}

/// Code and reason of a refusal, without the words for people.
fn short((ok, reply): (bool, Value)) -> Value {
    assert!(!ok, "{reply}");
    let mut short = json!({"code": reply["code"]});
    if let Some(detail) = reply.get("detail") {
        short["reason"] = detail["reason"].clone();
    }
    short
}

#[tokio::test]
async fn a_phone_registers_and_replaces_its_second_key_without_touching_the_first() {
    let fixture = Fixture::new("tap-phone");
    let phone = fixture.phone;
    let mut changes = fixture.store.management_signals.subscribe_pairing();
    assert_eq!(
        short(call(&fixture, phone, by_p256(1, TAP)).await),
        refused("no_approval_key")
    );
    let none = (true, fixture.reply(json!({"state": "none"})));
    assert_eq!(call(&fixture, phone, tap_status()).await, none);

    assert!(call(&fixture, phone, register(&public_key(1))).await.0);
    let before = call(&fixture, phone, status()).await;
    let is = |state: &str, tap: u8| {
        let fingerprint = key_fingerprint(&point(tap));
        (
            true,
            fixture.reply(json!({"state": state, "fingerprint": fingerprint})),
        )
    };
    for (request, expected, wakes) in [
        (by_p256(1, TAP), is("registered", TAP), true),
        (by_p256(1, TAP), is("already_registered", TAP), false),
        (tap_status(), is("registered", TAP), false),
        (by_p256(1, TAP + 1), is("replaced", TAP + 1), true),
        (tap_status(), is("registered", TAP + 1), false),
    ] {
        changes.mark_unchanged();
        assert_eq!(call(&fixture, phone, request).await, expected);
        assert_eq!(changes.has_changed().unwrap(), wakes, "{expected:?}");
    }
    assert_eq!(call(&fixture, phone, status()).await, before);

    // Every refusal leaves the key that is there.
    assert_eq!(
        short(call(&fixture, phone, by_p256(2, TAP)).await),
        refused("other_approval_key")
    );
    let unsigned = tap_register(params(&point(1), TAP, |bytes| sign(2, bytes)));
    assert_eq!(
        short(call(&fixture, phone, unsigned).await),
        refused("signature")
    );
    // A second key can't bring in a further one.
    let by_tap = tap_register(params(&point(1), TAP, |bytes| sign(TAP + 1, bytes)));
    assert_eq!(
        short(call(&fixture, phone, by_tap).await),
        refused("signature")
    );
    assert_eq!(
        short(call(&fixture, phone, without_holding(1, TAP)).await),
        refused("tap_key_signature")
    );
    assert_eq!(
        call(&fixture, phone, tap_status()).await,
        is("registered", TAP + 1)
    );

    // The first key ends, and the second one with it.
    let counter = 1;
    assert_eq!(
        fixture.store.consent_key_remove(phone, counter).unwrap(),
        Some(true)
    );
    assert_eq!(call(&fixture, phone, tap_status()).await, none);
}

#[tokio::test]
async fn malformed_statements_and_other_members_are_refused_as_invalid() {
    let fixture = Fixture::new("tap-invalid");
    let phone = fixture.phone;
    assert!(call(&fixture, phone, register(&public_key(1))).await.0);
    let good = by_p256(1, TAP)["params"].clone();
    let text = |statement: &str| {
        json!({
            "statement": URL_SAFE_NO_PAD.encode(statement),
            "signature": URL_SAFE_NO_PAD.encode(sign(1, statement.as_bytes())),
            "tap_key_signature": URL_SAFE_NO_PAD.encode(sign(TAP, statement.as_bytes())),
        })
    };
    let first = key_fingerprint(&point(1));
    let tap = URL_SAFE_NO_PAD.encode(point(TAP));
    let statement = |first: &str, tap: &str, v: &str| {
        format!(
            r#"{{"approval_key_fingerprint":"{first}","tap_public_key_b64url":"{tap}","v":"{v}"}}"#
        )
    };
    let right = statement(&first, &tap, "ck-tap-key/v1");
    assert_eq!(text(&right), good, "the statement of the design");
    let compressed = p256::ecdsa::SigningKey::from_slice(&[TAP; 32])
        .unwrap()
        .verifying_key()
        .to_encoded_point(true);
    let changed = |name: &str, value: Value| {
        let mut params = good.clone();
        params[name] = value;
        params
    };
    let mut from_the_first_key_alone = good.clone();
    from_the_first_key_alone
        .as_object_mut()
        .unwrap()
        .remove("tap_key_signature");
    for (name, params) in [
        ("no signature of the second key", from_the_first_key_alone),
        (
            "a padded signature of the second key",
            changed("tap_key_signature", json!("AA==")),
        ),
        (
            "a number as the signature of the second key",
            changed("tap_key_signature", json!(1)),
        ),
        ("a space", text(&right.replace(':', ": "))),
        (
            "another order",
            text(&format!(
                r#"{{"v":"ck-tap-key/v1","approval_key_fingerprint":"{first}","tap_public_key_b64url":"{tap}"}}"#
            )),
        ),
        (
            "a further member",
            text(&right.replace(r#","v""#, r#","u":"1","v""#)),
        ),
        (
            "a repeated member",
            text(&right.replace(r#","v""#, r#","v":"ck-tap-key/v1","v""#)),
        ),
        (
            "an escaped character",
            text(&right.replace("ck-tap", r"\u0063k-tap")),
        ),
        (
            "another version",
            text(&statement(&first, &tap, "ck-tap-key/v2")),
        ),
        (
            "an upper case fingerprint",
            text(&statement(&first.to_uppercase(), &tap, "ck-tap-key/v1")),
        ),
        (
            "a compressed point",
            text(&statement(
                &first,
                &URL_SAFE_NO_PAD.encode(compressed),
                "ck-tap-key/v1",
            )),
        ),
        (
            "an RSA key",
            text(&statement(
                &first,
                &URL_SAFE_NO_PAD.encode(rsa::SPKI),
                "ck-tap-key/v1",
            )),
        ),
        (
            "a padded key",
            text(&statement(&first, &format!("{tap}="), "ck-tap-key/v1")),
        ),
        (
            "the first key itself",
            text(&statement(
                &first,
                &URL_SAFE_NO_PAD.encode(point(1)),
                "ck-tap-key/v1",
            )),
        ),
        ("no JSON", text("tap")),
        (
            "no signature",
            json!({"statement": good["statement"], "tap_key_signature": good["tap_key_signature"]}),
        ),
        ("a padded signature", changed("signature", json!("AA=="))),
        ("a number", changed("signature", json!(1))),
        ("another member", changed("confirm", json!("x"))),
        ("an unexpected chain", changed("chain", json!(["AA"]))),
        ("a malformed chain", changed("chain", json!([]))),
        ("no object", json!([])),
    ] {
        let answer = short(call(&fixture, phone, tap_register(params)).await);
        assert_eq!(answer, json!({"code": "tap_key_invalid"}), "{name}");
    }
    let mut asked = tap_status();
    asked["params"]["x"] = json!(1);
    assert_eq!(
        short(call(&fixture, phone, asked).await)["code"],
        "tap_key_invalid"
    );
    assert_eq!(call(&fixture, phone, tap_status()).await.1["state"], "none");
    assert!(call(&fixture, phone, tap_register(good)).await.0);
}

/// Who may call: the rules of the first key, and for the registration that of
/// its status, because a paired app may bring its second key itself.
#[test]
fn the_caller_rules_are_those_of_the_first_key() {
    let identity = |harness: &str, build_class: Option<&str>| {
        let mut identity = subc_protocol::BindIdentity::new("test", harness);
        identity.harness = harness.into();
        identity.build_class = build_class.map(Into::into);
        identity
    };
    let production = Some(subc_protocol::BUILD_CLASS_PRODUCTION);
    for name in PEER_OPERATIONS {
        assert!(is_approval_operation(
            MODULE,
            CallSurfaceKind::Management,
            name
        ));
        for (identity, admitted) in [
            (identity("fed-phone:x", production), true),
            (identity("fed-phone:x", None), false),
            (identity("fed-app:x", None), true),
            (identity("fed-computer:x", production), false),
        ] {
            assert_eq!(
                approval_identity_admits(&identity, name),
                admitted,
                "{name}, {identity:?}"
            );
        }
    }
    assert!(approval_operation_is_mutating(REGISTER));
    assert!(!approval_operation_is_mutating(STATUS));
    let listed = |add: fn(&mut Value, &str)| {
        let mut snapshot = json!({"modules": []});
        add(&mut snapshot, "1");
        let operations = &snapshot["modules"][0]["management"]["operations"];
        PEER_OPERATIONS.iter().all(|name| {
            operations
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["name"] == *name)
        })
    };
    assert!(listed(add_to_snapshot) && listed(add_app_operations_to_snapshot));
}

/// A vouched app and the app of this computer, each with a first key that signs
/// with RSA.
#[tokio::test]
async fn desktop_apps_register_a_second_key_for_an_rsa_first_key() {
    let fixture = Fixture::new("tap-apps");
    let (app, voucher) = app_and_voucher(&fixture);
    vouch(&fixture, app, voucher, rsa::SPKI);
    let (ok, reply) = call(&fixture, app, tap_register(rsa_params(TAP))).await;
    assert!(ok, "{reply}");
    let fingerprint = key_fingerprint(&point(TAP));
    assert_eq!(
        (&reply["state"], &reply["fingerprint"]),
        (&json!("registered"), &json!(fingerprint))
    );
    assert_eq!(reply["device_fingerprint"], app.fingerprint());
    let wrong = params(rsa::SPKI, TAP + 1, |bytes| rsa::sign(bytes, true).to_vec());
    assert_eq!(
        short(call(&fixture, app, tap_register(wrong)).await),
        refused("signature")
    );

    // The local app has its own place, with keys of its own.
    let register = |params: Value| json!({"method": LOCAL_REGISTER, "params": params});
    let status = json!({"method": LOCAL_STATUS, "params": {}});
    let local = params(&point(9), TAP + 2, |bytes| sign(9, bytes));
    let refusal = |reason| json!({"code": "fed_tap_key_refused", "reason": reason});
    assert_eq!(
        short(local_call(&fixture, true, &register(local.clone())).await),
        refusal("no_approval_key")
    );
    register_local(&fixture, &point(9));
    assert_eq!(
        local_call(&fixture, true, &status).await,
        (true, json!({"registered": false}))
    );
    let first = local_call(&fixture, true, &register(local.clone())).await;
    assert!(first.0, "{first:?}");
    assert!(first.1["registered_at_ms"].is_u64());
    assert_eq!(first.1["fingerprint"], key_fingerprint(&point(TAP + 2)));
    let again = local_call(&fixture, true, &register(local.clone())).await;
    assert_eq!(again, first, "nothing changes");
    assert_eq!(local_call(&fixture, true, &status).await, first);

    let mut chained = local.clone();
    chained["chain"] = json!(["AA"]);
    assert_eq!(
        short(local_call(&fixture, true, &register(chained)).await)["code"],
        "fed_tap_key_invalid"
    );
    let other = params(&point(8), TAP + 3, |bytes| sign(8, bytes));
    assert_eq!(
        short(local_call(&fixture, true, &register(other)).await),
        refusal("other_approval_key")
    );
    let unsigned = params(&point(9), TAP + 3, |bytes| sign(8, bytes));
    assert_eq!(
        short(local_call(&fixture, true, &register(unsigned)).await),
        refusal("signature")
    );
    let not_held = register(without_holding(9, TAP + 3)["params"].clone());
    assert_eq!(
        short(local_call(&fixture, true, &not_held).await),
        refusal("tap_key_signature")
    );
    for request in [&register(local), &status] {
        assert_eq!(
            short(local_call(&fixture, false, request).await)["code"],
            "fed_operator_app_only"
        );
    }
    assert_eq!(local_call(&fixture, true, &status).await, first);
}

/// A key has one role on a computer for good, whichever device brings it and
/// also after it ended there.
#[tokio::test]
async fn a_key_never_changes_between_first_and_second() {
    let fixture = Fixture::new("tap-roles");
    let phone = fixture.phone;
    let (app, voucher) = app_and_voucher(&fixture);
    assert!(call(&fixture, phone, register(&public_key(1))).await.0);
    assert!(call(&fixture, phone, by_p256(1, TAP)).await.0);
    // It is one now, and after this it was one.
    for has_ended in [false, true] {
        if has_ended {
            assert!(call(&fixture, phone, by_p256(1, TAP + 1)).await.0);
        }
        let second = point(TAP);
        assert_eq!(
            short(call(&fixture, phone, register(&second)).await),
            json!({"code": "consent_key_invalid"})
        );
        assert_eq!(
            vouch(&fixture, app, voucher, &second),
            fed_core::approval_key::Outcome::Refused(fed_core::approval_key::Refusal::BadKey)
        );
        let vault = json!({"method": crate::vault_approval_key::REGISTER,
            "params": {"public_key_b64url": URL_SAFE_NO_PAD.encode(second)}});
        let caller = subc_protocol::Principal::Reserved {
            module_id: "claustrum".into(),
        };
        let store = Arc::clone(&fixture.store);
        let answer = crate::vault_approval_key::handle(store, Some(&caller), &vault, None).await;
        assert!(
            matches!(&answer, HandlerOutcome::Error { code, .. } if code == "fed_bad_request"),
            "{answer:?}"
        );
        assert_eq!(fixture.store.local_approval_key().unwrap(), None);
        let first = call(&fixture, phone, status()).await.1;
        assert_eq!(first["fingerprint"], key_fingerprint(&public_key(1)));
    }

    // The other way: a first key of another device, and one that ended.
    vouch(&fixture, app, voucher, &point(5));
    for has_ended in [false, true] {
        if has_ended {
            vouch(&fixture, app, voucher, &point(6));
        }
        assert_eq!(
            short(call(&fixture, phone, by_p256(1, 5)).await),
            json!({"code": "tap_key_invalid"})
        );
    }
    let kept = call(&fixture, phone, tap_status()).await.1;
    assert_eq!(kept["fingerprint"], key_fingerprint(&point(TAP + 1)));
}

/// A device knows the public keys of others. If it could register one as its own
/// second key and then replace it, everything that the key signed before would
/// stop counting.
#[tokio::test]
async fn a_device_cannot_end_the_second_key_of_another_one() {
    let fixture = Fixture::new("tap-shared");
    let phone = fixture.phone;
    let (app, voucher) = app_and_voucher(&fixture);
    vouch(&fixture, app, voucher, &point(5));
    assert!(call(&fixture, phone, register(&public_key(1))).await.0);
    assert!(call(&fixture, phone, by_p256(1, TAP)).await.0);
    let book =
        || fixture.store.fleet_keys().unwrap().tap_devices[&key_fingerprint(&point(TAP))].clone();
    let before = book();
    assert_eq!(
        short(call(&fixture, app, without_holding(5, TAP)).await),
        refused("tap_key_signature")
    );
    let own = call(&fixture, app, by_p256(5, TAP + 1)).await;
    assert_eq!(own.1["state"], "registered", "nothing was there to replace");
    assert_eq!(book(), before);
}

/// A key that was a second one never becomes an approval key. So a device must
/// not be able to spend another one's approval key before that one registers it.
#[tokio::test]
async fn a_device_cannot_keep_another_one_from_registering_its_approval_key() {
    let fixture = Fixture::new("tap-squat");
    let (app, voucher) = app_and_voucher(&fixture);
    vouch(&fixture, app, voucher, &point(5));
    assert_eq!(
        short(call(&fixture, app, without_holding(5, 1)).await),
        refused("tap_key_signature")
    );
    crate::store::rdv_cli_unpair_device(&fixture.root.join("store.db"), app).unwrap();
    let answer = call(&fixture, fixture.phone, register(&public_key(1))).await;
    assert!(answer.0, "{answer:?}");
}

/// A settings answer of a paired phone, signed with its second key.
#[tokio::test]
async fn the_second_key_approves_no_settings_change() {
    let fixture = Fixture::new("tap-settings");
    assert!(
        call(&fixture, fixture.phone, register(&public_key(1)))
            .await
            .0
    );
    let (ok, reply) = call(&fixture, fixture.phone, by_p256(1, TAP)).await;
    assert!(ok);
    let card = CardBinding {
        decline_only: false,
        elicitation_id: "el_tap".into(),
        round: 0,
        plan_digest: format!("sha256:{}", "ab".repeat(32)),
        base_revision: "7".into(),
        filed_at_ms: 1_763_100_000_000,
        expires_at_ms: 1_763_100_300_000,
    };
    let device_fingerprint = reply["device_fingerprint"].as_str().unwrap();
    let statement = Statement {
        computer: COMPUTER_HEX.into(),
        signer: StatementSigner::Paired {
            device_fingerprint: device_fingerprint.into(),
            pairing_id: reply["pairing_id"].as_str().unwrap().into(),
        },
        elicitation_id: card.elicitation_id.clone(),
        round: 0,
        plan_digest: card.plan_digest.clone(),
        base_revision: card.base_revision.clone(),
        approved: true,
        issued_at_ms: card.filed_at_ms + 2_000,
    };
    let bytes = statement.to_bytes();
    let directory = crate::config_consent::StoreDirectory::new(Arc::clone(&fixture.store));
    let verdict = |seed| {
        verify(
            &bytes,
            Some(&sign(seed, &bytes)),
            "approve",
            Some(AnsweringSurface::Paired(device_fingerprint.into())),
            COMPUTER_HEX,
            &card,
            &directory,
        )
    };
    assert_eq!(verdict(1), Ok(()));
    assert_eq!(verdict(TAP), Err(Check::Signature));
}

/// What an Android phone sends for the second key `tap` of the first key
/// `first`, after `change` to its certificates.
fn by_android(
    fixture: &Fixture,
    first: u8,
    tap: u8,
    change: impl FnOnce(&mut chains::Case),
) -> Value {
    let mut request = by_p256(first, tap);
    request["params"]["chain"] = chain_text(&tap_chain_with(fixture.phone, tap, change));
    request
}

fn chain_text(chain: &[Vec<u8>]) -> Value {
    chain
        .iter()
        .map(|certificate| URL_SAFE_NO_PAD.encode(certificate))
        .collect()
}

async fn android_with_first_key(tag: &str) -> Fixture {
    let fixture = android(tag);
    let first = first_key_request(&fixture, APPROVAL_SEED, |_| {});
    assert!(call(&fixture, fixture.phone, first).await.0);
    fixture
}

type Change = fn(&mut chains::Case);

fn refused_chains() -> [(&'static str, Change, &'static str); 6] {
    [
        ("unlocked", unlocked, "unlocked"),
        (
            "software_key",
            |case| case.key().keymint_level = chains::SOFTWARE,
            "not_hardware",
        ),
        (
            "other_app",
            |case| {
                let app = chains::application(&["io.example.other"], &[chains::DIGEST]);
                chains::put(&mut case.key().software, 709, app);
            },
            "other_app",
        ),
        (
            "asks_the_person",
            |case| chains::into_approval_key(case.key()),
            "person_check",
        ),
        (
            "asks_nobody_only_in_software",
            |case| {
                let nobody = chains::remove(&mut case.key().hardware, 503);
                chains::put(&mut case.key().software, 503, nobody);
            },
            "person_check",
        ),
        (
            "approval_keys_challenge",
            |case| {
                let phone = PublicKey::from_hex(&"02".repeat(32)).unwrap();
                case.key().challenge = ProofChallenge::approval_key(&phone).as_bytes().to_vec();
            },
            "invalid",
        ),
    ]
}

#[tokio::test]
async fn an_android_second_key_needs_certificates_of_its_own() {
    let fixture = android_with_first_key("tap-android").await;
    let phone = fixture.phone;
    let attestation = |reason: &str| json!({"code": "attestation_refused", "reason": reason});
    assert_eq!(
        short(call(&fixture, phone, by_p256(APPROVAL_SEED, TAP)).await),
        json!({"code": "attestation_required"})
    );
    for before in [None, Some(TAP + 1)] {
        if let Some(tap) = before {
            let first = by_android(&fixture, APPROVAL_SEED, tap, |_| {});
            assert!(call(&fixture, phone, first).await.0);
        }
        let kept = call(&fixture, phone, tap_status()).await;
        for (name, change, reason) in refused_chains() {
            let request = by_android(&fixture, APPROVAL_SEED, TAP, change);
            assert_eq!(
                short(call(&fixture, phone, request).await),
                attestation(reason),
                "{name}"
            );
        }
        // Right certificates, but of another second key.
        let mut request = by_p256(APPROVAL_SEED, TAP);
        request["params"]["chain"] = chain_text(&tap_chain_with(phone, TAP + 2, |_| {}));
        assert_eq!(
            short(call(&fixture, phone, request).await),
            attestation("invalid")
        );
        // The chain of a first key, unchanged.
        let mut request = by_p256(APPROVAL_SEED, TAP);
        request["params"]["chain"] = chain_text(&approval_chain_with(phone, TAP, |_| {}));
        assert_eq!(
            short(call(&fixture, phone, request).await),
            attestation("invalid")
        );
        assert_eq!(call(&fixture, phone, tap_status()).await, kept);
    }

    let genuine = by_android(&fixture, APPROVAL_SEED, TAP, |_| {});
    list(&fixture, 0, crate::android_proof::fixture::TAP_SERIAL);
    assert_eq!(
        short(call(&fixture, phone, genuine.clone()).await),
        attestation("revoked")
    );
    list(&fixture, 8 * DAY_MS, OTHER_SERIAL);
    assert_eq!(
        short(call(&fixture, phone, genuine.clone()).await),
        json!({"code": "attestation_unavailable"})
    );
    list(&fixture, 0, OTHER_SERIAL);
    assert_eq!(
        call(&fixture, phone, genuine).await.1["state"],
        json!("replaced")
    );
    assert_eq!(stored(&fixture), Some(public_key(APPROVAL_SEED).to_vec()));
}

/// The other direction: the chain of a second key never makes a first one, not
/// even if the key asked the person.
#[tokio::test]
async fn a_second_keys_chain_is_no_first_keys_chain() {
    let fixture = android("tap-chain-as-first");
    let phone = fixture.phone;
    for change in [(|_| {}) as Change, |case| {
        chains::into_approval_key(case.key())
    }] {
        let chain = tap_chain_with(phone, APPROVAL_SEED, change);
        let request = with_chain(&public_key(APPROVAL_SEED), &chain);
        assert_eq!(
            short(call(&fixture, phone, request).await),
            json!({"code": "attestation_refused", "reason": "invalid"})
        );
    }
    assert_eq!(stored(&fixture), None);
}

/// A chain that arrives with a call that is refused anyway isn't checked: the
/// store's answer comes first, and Google isn't asked.
#[tokio::test]
async fn an_android_phone_hears_about_its_first_key_before_the_certificates() {
    let fixture = android("tap-android-order");
    let request = by_android(&fixture, APPROVAL_SEED, TAP, unlocked);
    assert_eq!(
        short(call(&fixture, fixture.phone, request).await),
        refused("no_approval_key")
    );
}

/// The transaction decides, whatever was read before it.
#[test]
fn a_registration_is_judged_at_the_moment_of_its_write() {
    let fixture = Fixture::new("tap-late");
    let register = |counter| {
        fixture
            .store
            .tap_key_register(fixture.phone, counter, &signed(1, TAP), None, now_ms)
            .unwrap()
    };
    assert_eq!(
        register(1),
        TapKeyRegistration::Refused(TapKeyRefusal::NoApprovalKey)
    );
    fixture
        .store
        .consent_key_register(fixture.phone, 1, &public_key(1), now_ms)
        .unwrap()
        .unwrap();
    assert_eq!(register(2), TapKeyRegistration::Stale);
    assert!(matches!(register(1), TapKeyRegistration::Stored { .. }));
}

/// Compare the generated samples with the published ones, or write them to the
/// file that `WRITE_TAP_KEY_VECTORS` names.
#[tokio::test]
async fn tap_key_vectors_match_production() {
    let fixture = Fixture::new("tap-vectors");
    let phone = fixture.phone;
    let (app, voucher) = app_and_voucher(&fixture);
    let normalized = |mut reply: Value| {
        if reply.get("registered_at_ms").is_some() {
            reply["registered_at_ms"] = json!(100);
        }
        reply
    };
    let sample = |params: &Value, form: &str, first: &[u8]| {
        let statement = URL_SAFE_NO_PAD.decode(params["statement"].as_str().unwrap());
        json!({
            "first_key_form": form,
            "first_public_key_b64url": URL_SAFE_NO_PAD.encode(first),
            "second_public_key_b64url": URL_SAFE_NO_PAD.encode(point(TAP)),
            "second_key_fingerprint": key_fingerprint(&point(TAP)),
            "statement_text": String::from_utf8(statement.unwrap()).unwrap(),
            "params": params,
        })
    };
    let statements = [
        sample(&by_p256(1, TAP)["params"], "p256_sec1", &point(1)),
        sample(&rsa_params(TAP), "rsa2048_spki", rsa::SPKI),
    ];

    let mut cases = Vec::new();
    let mut paired = async |fixture: &Fixture, group: &str, name: &str, peer, request: Value| {
        let (ok, reply) = call(fixture, peer, request.clone()).await;
        let outcome = if ok { "reply" } else { "error" };
        cases.push(json!({"device": group, "name": name, "request": request, outcome: reply}));
        reply
    };
    let mut first_member = by_p256(1, TAP);
    first_member["params"]["confirm"] = json!("x");
    let as_first = tap_register(params(&point(1), 1, |bytes| sign(1, bytes)));
    let unsigned = tap_register(params(&point(1), TAP, |bytes| sign(2, bytes)));
    let spaced = statements[0]["statement_text"].as_str().unwrap();
    let spaced = spaced.replace(',', ", ");
    let not_canonical = tap_register(json!({
        "statement": URL_SAFE_NO_PAD.encode(&spaced),
        "signature": URL_SAFE_NO_PAD.encode(sign(1, spaced.as_bytes())),
        "tap_key_signature": URL_SAFE_NO_PAD.encode(sign(TAP, spaced.as_bytes())),
    }));
    let mut one_signature = by_p256(1, TAP);
    let members = one_signature["params"].as_object_mut().unwrap();
    members.remove("tap_key_signature");
    let mut chained = by_p256(1, TAP);
    chained["params"]["chain"] = json!(["AA"]);
    let reply = paired(&fixture, "phone", "no_approval_key", phone, by_p256(1, TAP)).await;
    assert_eq!(reply["detail"]["reason"], "no_approval_key");
    assert!(call(&fixture, phone, register(&public_key(1))).await.0);
    for (name, request, expected) in [
        ("status_none", tap_status(), "none"),
        ("registered", by_p256(1, TAP), "registered"),
        ("the_same_key_again", by_p256(1, TAP), "already_registered"),
        ("status_registered", tap_status(), "registered"),
        ("replaced", by_p256(1, TAP + 1), "replaced"),
        ("another_member", first_member, "tap_key_invalid"),
        (
            "a_statement_that_is_not_canonical",
            not_canonical,
            "tap_key_invalid",
        ),
        ("the_first_key_as_the_second", as_first, "tap_key_invalid"),
        ("a_chain_from_an_iphone", chained, "tap_key_invalid"),
        ("other_approval_key", by_p256(2, TAP), "other_approval_key"),
        ("signature", unsigned, "signature"),
        ("no_tap_key_signature", one_signature, "tap_key_invalid"),
        (
            "tap_key_signature",
            without_holding(1, TAP),
            "tap_key_signature",
        ),
    ] {
        let reply = paired(&fixture, "phone", name, phone, request).await;
        let words = [&reply["state"], &reply["detail"]["reason"], &reply["code"]];
        assert!(words.contains(&&json!(expected)), "{name}: {reply}");
    }
    let away = |from: &str, to: &str| {
        rusqlite::Connection::open(fixture.root.join("store.db"))
            .unwrap()
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    away("consent_keys", "consent_keys_away");
    for (name, request) in [
        ("unavailable", by_p256(1, TAP)),
        ("status_unavailable", tap_status()),
    ] {
        let reply = paired(&fixture, "phone", name, phone, request).await;
        assert_eq!(reply["code"], "tap_key_unavailable", "{name}");
    }
    away("consent_keys_away", "consent_keys");

    vouch(&fixture, app, voucher, rsa::SPKI);
    for (name, request) in [
        ("registered_by_an_rsa_key", tap_register(rsa_params(0x81))),
        ("status_registered", tap_status()),
    ] {
        let reply = paired(&fixture, "app", name, app, request).await;
        assert_eq!(reply["state"], "registered", "{name}");
    }

    let phone_with_proof = android_with_first_key("tap-vectors-android").await;
    let android = |tap, change: Change| by_android(&phone_with_proof, APPROVAL_SEED, tap, change);
    let mut wrong = vec![("no_chain", by_p256(APPROVAL_SEED, TAP), "")];
    for (name, change, reason) in refused_chains() {
        wrong.push((name, android(TAP, change), reason));
    }
    let mut other = by_p256(APPROVAL_SEED, TAP);
    other["params"]["chain"] = chain_text(&tap_chain_with(phone, TAP + 2, |_| {}));
    wrong.push(("chain_of_another_key", other, "invalid"));
    let mut first_chain = by_p256(APPROVAL_SEED, TAP);
    first_chain["params"]["chain"] = chain_text(&approval_chain_with(phone, TAP, |_| {}));
    wrong.push(("chain_of_a_first_key", first_chain, "invalid"));
    let genuine = android(TAP, |_| {});
    let reply = paired(
        &phone_with_proof,
        "android",
        "registered",
        phone,
        genuine.clone(),
    )
    .await;
    assert_eq!(reply["state"], "registered");
    for (name, request, reason) in wrong {
        let name = format!("refused_{name}");
        let reply = paired(&phone_with_proof, "android", &name, phone, request).await;
        let expected = if reason.is_empty() {
            assert_eq!(reply["code"], "attestation_required");
            Value::Null
        } else {
            json!(reason)
        };
        assert_eq!(reply["detail"]["reason"], expected, "{name}");
    }
    let listed = android(TAP + 1, |case| case.chain[0].serial = vec![0x0b, 0x0b]);
    list(&phone_with_proof, 0, "b0b");
    let reply = paired(
        &phone_with_proof,
        "android",
        "refused_revoked",
        phone,
        listed,
    )
    .await;
    assert_eq!(reply["detail"]["reason"], "revoked");
    list(&phone_with_proof, 8 * DAY_MS, OTHER_SERIAL);
    let reply = paired(&phone_with_proof, "android", "no_list", phone, genuine).await;
    assert_eq!(reply["code"], "attestation_unavailable");
    let reply = paired(
        &phone_with_proof,
        "android",
        "status_after_the_refusals",
        phone,
        tap_status(),
    )
    .await;
    assert_eq!(reply["fingerprint"], key_fingerprint(&point(TAP)));

    let mut local = Vec::new();
    let local_register = |params: Value| json!({"method": LOCAL_REGISTER, "params": params});
    let status = json!({"method": LOCAL_STATUS, "params": {}});
    let not_held = local_register(without_holding(9, 0x91)["params"].clone());
    let by = |first: u8, signer: u8| {
        local_register(params(&point(first), 0x91, |bytes| sign(signer, bytes)))
    };
    let mut member = by(9, 9);
    member["params"]["chain"] = json!(["AA"]);
    for (name, is_app, request, code) in [
        ("no_approval_key", true, by(9, 9), "fed_tap_key_refused"),
        ("status_none", true, status.clone(), ""),
        ("registered", true, by(9, 9), ""),
        ("the_same_key_again", true, by(9, 9), ""),
        ("status_registered", true, status.clone(), ""),
        ("another_member", true, member, "fed_tap_key_invalid"),
        ("other_approval_key", true, by(8, 8), "fed_tap_key_refused"),
        ("signature", true, by(9, 8), "fed_tap_key_refused"),
        ("tap_key_signature", true, not_held, "fed_tap_key_refused"),
        ("another_route", false, by(9, 9), "fed_operator_app_only"),
        (
            "status_on_another_route",
            false,
            status.clone(),
            "fed_operator_app_only",
        ),
    ] {
        let (ok, reply) = local_call(&fixture, is_app, &request).await;
        assert_eq!(ok, code.is_empty(), "{name}: {reply}");
        if !ok {
            assert_eq!(reply["code"], code, "{name}");
        }
        let outcome = if ok { "reply" } else { "error" };
        local.push(
            json!({"name": name, "on_the_apps_route": is_app, "request": request,
            outcome: normalized(reply)}),
        );
        if name == "no_approval_key" {
            register_local(&fixture, &point(9));
        }
    }
    away("consent_keys", "consent_keys_away");
    for (name, request) in [("unavailable", by(9, 9)), ("status_unavailable", status)] {
        let (_, reply) = local_call(&fixture, true, &request).await;
        assert_eq!(reply["code"], "fed_tap_key_unavailable", "{name}");
        local.push(
            json!({"name": name, "on_the_apps_route": true, "request": request, "error": reply}),
        );
    }

    let generated = json!({
        "version": 1,
        "computer": COMPUTER_HEX,
        "phone_static_key_hex": phone.to_hex(),
        "app_static_key_hex": app.to_hex(),
        "challenge": hex::encode(ProofChallenge::tap_key(&phone).as_bytes()),
        "statements": statements,
        "paired": cases,
        "local": local,
    });
    let generated = serde_json::to_string_pretty(&generated).unwrap() + "\n";
    if let Some(output) = std::env::var_os("WRITE_TAP_KEY_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/tap-key-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}
