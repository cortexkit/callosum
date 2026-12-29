//! The paired app that other teams' tests drive over stdin and stdout, against
//! a real daemon.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_fed_client::{
    control::{account_binding_for_pin, RegistryUpdateView},
    CredentialStore,
};
use fed_app_stdio::{Device, MemoryStore};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    pairing::{derive_psk, QrPayload},
    rdv::{AccountSigningKeyPin, RegistryRow, FED_SERVE_CAPABILITY},
};
use fed_module::PAIRING_QR_CONFIRM_OPERATION;
use serde_json::{json, Value};
use subc_client_rs::{ConsumerOptions, SubcConsumer};
use subc_protocol::manifest::ExecutionMode;

use super::{wait_until, Probe, MODULE, WAIT};
use crate::{
    common::{
        ckdev_binary,
        forwarded_provider::{wait_pinned, Driver, ProviderLink},
        modeflip,
    },
    qr_pairing::seed_window,
    remote_pairing::{call as call_computer, seed_registry, start_computer_with_modules},
};

#[path = "../../../../app-stdio/tests/support/app.rs"]
pub(crate) mod support;

use support::{by_id, App};

/// Put into the app's storage what a join and the account's device list leave
/// there: the sign-in, and rows for the app itself and for the computer.
fn join_account(store: &MemoryStore, app: PublicKey, computer: PublicKey) {
    let claims = URL_SAFE_NO_PAD.encode(json!({"account_id":"example"}).to_string());
    let pin = AccountSigningKeyPin {
        key_id: "example-key".into(),
        ed25519_pubkey_hex: "11".repeat(32),
    };
    store
        .publish_sign_in(format!("{claims}.unsigned"), pin.clone())
        .unwrap();
    let row = |key: PublicKey, name: &str, capabilities: &[&str]| RegistryRow {
        x25519_pubkey_hex: key.to_hex(),
        ed25519_pubkey_hex: "11".repeat(32),
        name: name.into(),
        platform: "linux".into(),
        capabilities: capabilities.iter().map(|&name| name.to_owned()).collect(),
        candidates: vec![],
        last_seen_ms: 1u64.into(),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: "example-enrollment".into(),
        supersession_generation: None,
    };
    store
        .apply_registry_view(
            &account_binding_for_pin("example", &pin),
            RegistryUpdateView::Snapshot {
                server_seq: 1,
                rows: vec![
                    row(app, "Example desk", &[]),
                    row(computer, "Example computer", &[FED_SERVE_CAPABILITY]),
                ],
                retained: Default::default(),
            },
        )
        .unwrap();
}

fn call(id: &str, module: &str, method: &str, params: Value) -> Value {
    json!({"id": id, "op": "call", "module": module, "method": method, "params": params})
}

#[tokio::test]
#[ignore = "requires a sibling daemon with test-support and loopback federation listeners"]
async fn stdio_app_pairs_reads_changes_and_watches_over_a_real_daemon() {
    let binary = ckdev_binary(std::path::PathBuf::from(
        std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON").expect(
            "set CALLOSUM_OPERATOR_TEST_DAEMON to ck-subc-under-test built with --features test-support",
        ),
    ));
    let computer = DeviceKeypair::generate().unwrap();
    let key = DeviceKeypair::generate().unwrap();
    let probe = Arc::new(Probe::default());
    let provider = ProviderLink::start(MODULE, Driver::Leaf(Arc::clone(&probe))).await;
    let tool = modeflip::Registration::prepare(ExecutionMode::Mutating, false, None).await;
    // The computer listens only once it has a paired device, and this test
    // writes the open pairing window into its store itself.
    let paired_already = DeviceKeypair::generate().unwrap().public();
    let (daemon, store, address) = start_computer_with_modules(
        &binary,
        &computer,
        paired_already,
        "approve-interactively\n",
        |settings| {
            settings["expose_profiles"]["mobile"] = json!({"expose":[
                {"module":MODULE,"operation":"read"},
                {"module":MODULE,"operation":"change"},
                {"module":MODULE,"operation":"watch"},
                {"module":"modeflip","tool":"write"}
            ]});
        },
        json!({ (MODULE): provider.module_config(), "modeflip": tool.module_config() }),
    )
    .await;
    wait_pinned(&daemon.connection_file, MODULE, None, WAIT).await;
    tool.wait_ready(&daemon.connection_file, WAIT).await;

    seed_registry(&store, &[(key.public(), "Example desk", "linux", "[]")]);
    let secret = [0x83; 32];
    let window = seed_window(
        &rusqlite::Connection::open(&store).unwrap(),
        &derive_psk(computer.public(), &secret),
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = QrPayload {
        computer_key: computer.public(),
        secret,
        expiry_unix: u32::try_from(now).unwrap() + 300,
        name: "Example computer".into(),
        hints: vec![],
    }
    .encode()
    .unwrap();

    let device = Device::new(key.clone());
    join_account(device.store(), key.public(), computer.public());
    let mut app = App::start(Arc::new(device));
    let shown = app
        .ask(json!({"id":"pair","op":"pair","code":code,"addresses":[address]}))
        .await;
    let words: Vec<_> = shown["event"]["words"]
        .as_array()
        .unwrap_or_else(|| panic!("no words to show: {shown}"))
        .iter()
        .map(|word| word.as_str().unwrap())
        .collect();
    let local = SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    assert_eq!(
        call_computer(
            &local,
            PAIRING_QR_CONFIRM_OPERATION,
            json!({"window_id":window,"words":words.join(" ")}),
        )
        .await
        .unwrap(),
        json!({"result":"granted"})
    );
    assert_eq!(
        app.next().await,
        json!({"id":"pair","event":{"granted":true}})
    );
    app.send(json!({"id":"confirm","op":"pair_confirm","pair":"pair","accepted":true}))
        .await;
    assert_eq!(
        by_id([app.next().await, app.next().await]),
        [
            json!({"id":"confirm","ok":{}}),
            json!({"id":"pair","ok":{"computer":computer.public().fingerprint()}})
        ]
    );

    // The first request goes out before there is a connection or a catalog.
    assert_eq!(
        app.ask(call("read", MODULE, "read", json!({}))).await,
        json!({"id":"read","ok":{"reply":{"daemon":"target"}}})
    );
    let answer = app.ask(json!({"id":"catalog","op":"catalog"})).await;
    let modules = answer["ok"]["modules"].as_array().unwrap();
    let module = |name: &str| {
        modules
            .iter()
            .find(|module| module["module"] == name)
            .unwrap_or_else(|| panic!("{name} isn't in the catalog: {answer}"))
    };
    assert_eq!(
        module(MODULE)["operations"],
        json!([
            {"name":"change","kind":"change","watch":false},
            {"name":"read","kind":"read","watch":false},
            {"name":"watch","kind":"read","watch":true},
        ])
    );
    assert_eq!(
        module("modeflip")["tools"],
        json!([{"name":"write","kind":"change"}])
    );

    assert_eq!(
        app.ask(call("change", MODULE, "change", json!({"to":"blue"})))
            .await,
        json!({"id":"change","ok":{"reply":{"changed":{"to":"blue"}}}})
    );
    assert_eq!(
        app.ask(call("refused", MODULE, "change", json!({"refuse":true})))
            .await,
        json!({"id":"refused","error":{"code":"example_refused",
            "message":"the example module refused","detail":{"why":"asked to"},"ran":"yes"}})
    );
    // The tool answers with text that isn't JSON. It ran all the same, once.
    let answer = app.ask(call("tool", "modeflip", "write", json!({}))).await;
    assert_eq!(answer["error"]["code"], "reply_not_json", "{answer}");
    assert_eq!(answer["error"]["ran"], "yes", "{answer}");
    assert_eq!(tool.journal.counts(), (1, 1));
    // Not in the catalog, so it counts as a change; the computer refuses it.
    let answer = app.ask(call("hidden", MODULE, "hidden", json!({}))).await;
    assert_eq!(answer["error"]["ran"], "no", "{answer}");

    let watch =
        |id: &str| json!({"id":id,"op":"watch","module":MODULE,"method":"watch","params":{}});
    let notice = |id: &str| json!({"id":id,"event":{"notice":{"event":"daemon-watch"}}});
    assert_eq!(app.ask(watch("first")).await, notice("first"));
    assert_eq!(app.ask(watch("second")).await, notice("second"));
    app.send(json!({"id":"end","op":"unwatch","watch":"first"}))
        .await;
    assert_eq!(
        by_id([app.next().await, app.next().await]),
        [
            json!({"id":"end","ok":{}}),
            json!({"id":"first","ok":{"ended":"unsubscribed"}})
        ]
    );

    // The end of the input ends the other watch at the module too.
    assert_eq!(
        app.end().await,
        [json!({"id":"second","ok":{"ended":"unsubscribed"}})]
    );
    wait_until("both watches cancelled at the module", || {
        probe.cancelled() == 2
    })
    .await;
}
