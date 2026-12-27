//! Samples taken from real management replies, without a pairing hub or cloud.

use super::*;
use fed_core::{
    identity::PublicKey,
    rdv::{RegistryRow, FED_SERVE_CAPABILITY},
};
use fed_module::store::{
    rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
    RdvPairingConfirmationOutcome,
};
use fed_runtime::fixture::Fixture;
use serde_json::json;
use sha2::Digest;
use subc_client_rs::{test_support::ModuleHarness, RouteBindRequest, RouteHandle};
use subc_protocol::{BindIdentity, FrameType, MachineId, Principal, RouteTarget};

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER_ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const RECEIVED_AT: u64 = 1_798_330_000_000;
const LAST_SEEN: u64 = 1_798_000_000_000;
const METHOD: &str = fed_module::ACCOUNT_DEVICES_READ_OPERATION;

fn bind(channel: u16, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(channel, 1),
        RouteTarget::ManagementSurface {
            module_id: "callosum".into(),
        },
        BindIdentity::new("test", "account-devices-samples"),
    )
    .with_principal(principal)
}

async fn call(
    module: &mut ModuleHarness,
    route: RouteHandle,
    id: &str,
    caller: &str,
    request: Value,
    ty: FrameType,
) -> Value {
    let corr = module
        .send_request(route, serde_json::to_vec(&request).unwrap())
        .await;
    let frame = tokio::time::timeout(Duration::from_secs(30), module.read_reply(route, corr))
        .await
        .expect("management reply within hang guard");
    assert_eq!(frame.header.ty, ty, "{id}");
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    json!({"id": id, "caller": caller, "request": request,
           (if ty == FrameType::Response { "reply" } else { "error" }): body})
}

fn registry_row(key: PublicKey, name: &str, platform: &str, serves: bool) -> RegistryRow {
    RegistryRow {
        x25519_pubkey_hex: key.to_hex(),
        ed25519_pubkey_hex: "22".repeat(32),
        name: name.into(),
        platform: platform.into(),
        capabilities: if serves {
            vec![FED_SERVE_CAPABILITY.into()]
        } else {
            vec![]
        },
        candidates: vec![],
        last_seen_ms: if serves {
            LAST_SEEN.into()
        } else {
            0u64.into()
        },
        online: !serves,
        reenrolled_after_tombstone: false,
        enrollment_id: String::new(),
        supersession_generation: None,
    }
}

fn seed(f: &Fixture, desk: PublicKey, unknown: PublicKey) -> (String, Vec<RegistryRow>) {
    let binding = f.store.qr_account_binding().unwrap().unwrap();
    let own = f.local.public();
    let peers = [desk, f.phone, unknown, own];
    let names = [
        (desk, "Stu\u{200b}dio"),
        (f.phone, "Pocket"),
        (unknown, "\u{200b}"),
        (own, "Spare"),
    ];
    let rows = vec![
        registry_row(desk, names[0].1, "macos", true),
        registry_row(f.phone, names[1].1, "ios", false),
    ];
    f.store
        .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
            &peers.map(|key| (key, &[][..], None, None, false)),
            2,
            &[(desk, "macos"), (f.phone, "ios"), (own, "linux")],
            &names,
            Some(&binding),
            &[],
            Some(own),
            Some(&peers.into_iter().zip(rows.iter().cloned()).collect()),
        )
        .unwrap();
    (binding, rows)
}

#[tokio::test]
async fn account_devices_vectors_match_production() {
    let f = Fixture::new();
    f.store.qr_select_credential(None, 1).unwrap();
    let handler = tests::test_handler();
    let state = handler.state.clone();
    let mut module = ModuleHarness::start(move |_| handler, vec![]).await;
    let direct = module.bind_route(bind(7, Principal::Direct)).await;
    let reserved = module
        .bind_route(bind(
            8,
            Principal::Reserved {
                module_id: "ck".into(),
            },
        ))
        .await;
    let request = json!({"method": METHOD, "params": {}});
    let bad_params = json!({"method": METHOD, "params": {"account_id": OTHER_ACCOUNT}});
    let mut cases = Vec::new();

    let no_store = call(
        &mut module,
        direct,
        "store_unavailable",
        "direct",
        request.clone(),
        FrameType::Error,
    )
    .await;
    assert_eq!(no_store["error"]["code"], "fed_target_unavailable");
    cases.push(no_store);
    let refused = call(
        &mut module,
        reserved,
        "caller_checked_before_params",
        "reserved:ck",
        bad_params.clone(),
        FrameType::Error,
    )
    .await;
    assert_eq!(refused["error"]["code"], "fed_not_authorized");
    cases.push(refused);
    let malformed = call(
        &mut module,
        direct,
        "bad_params",
        "direct",
        bad_params,
        FrameType::Error,
    )
    .await;
    assert_eq!(malformed["error"]["code"], "fed_bad_request");
    cases.push(malformed);

    *state.store.lock().unwrap() = Some(f.store.clone());
    let signed_out = call(
        &mut module,
        direct,
        "not_signed_in",
        "direct",
        request.clone(),
        FrameType::Error,
    )
    .await;
    assert_eq!(signed_out["error"]["code"], "fed_not_ready");
    assert_eq!(
        signed_out["error"]["detail"],
        json!({"reason": "not_in_account"})
    );
    assert_eq!(
        signed_out["error"]["message"],
        fed_module::store::NOT_IN_ACCOUNT
    );
    cases.push(signed_out);

    f.change_account(ACCOUNT, "11");
    f.store
        .qr_select_credential(Some(&f.credential), 2)
        .unwrap();
    let waiting = call(
        &mut module,
        direct,
        "no_verified_list",
        "direct",
        request.clone(),
        FrameType::Error,
    )
    .await;
    assert_eq!(waiting["error"]["code"], "fed_not_ready");
    assert_eq!(
        waiting["error"]["detail"],
        json!({"reason": "no_device_list"})
    );
    assert_eq!(
        waiting["error"]["message"],
        fed_module::store::NO_DEVICE_LIST
    );
    cases.push(waiting.clone());

    let own = f.local.public();
    let own_id = MachineId::from_bytes([0x33; 16]);
    let desk_id = MachineId::from_bytes([0x44; 16]);
    let desk = PublicKey::try_from_bytes([0x24; 32]).unwrap();
    let unknown = PublicKey::try_from_bytes([0x42; 32]).unwrap();
    f.store.record_machine_id(&own_id).unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(&f.path, desk, i64::MAX as u64, Some(&desk_id))
        .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&f.path, desk, Some(&desk_id), "computer")
            .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let (binding, rows) = seed(&f, desk, unknown);

    let cached = call(
        &mut module,
        direct,
        "cached_list",
        "direct",
        request.clone(),
        FrameType::Response,
    )
    .await;
    let mut devices = vec![
        json!({"account_device": desk.to_hex(), "name": "Studio", "kind": "computer", "platform": "macos",
               "this_computer": false, "machine_id": desk_id.as_str()}),
        json!({"account_device": f.phone.to_hex(), "name": "Pocket", "kind": "other", "platform": "ios",
               "this_computer": false}),
        json!({"account_device": unknown.to_hex(), "kind": "other", "this_computer": false}),
        json!({"account_device": own.to_hex(), "name": "Spare", "kind": "computer", "platform": "linux",
               "this_computer": true, "machine_id": own_id.as_str()}),
    ];
    devices.sort_by(|a, b| {
        a["account_device"]
            .as_str()
            .cmp(&b["account_device"].as_str())
    });
    assert_eq!(
        cached["reply"],
        json!({"account_id": ACCOUNT, "live": false, "devices": devices})
    );
    cases.push(cached);

    f.store
        .management_signals
        .account_online
        .replace(Some(&binding), &rows, RECEIVED_AT);
    state.health.set_rendezvous(RendezvousHealth::Connected);
    let live = call(
        &mut module,
        direct,
        "live_list",
        "direct",
        request.clone(),
        FrameType::Response,
    )
    .await;
    for device in &mut devices {
        if device["account_device"] == desk.to_hex() {
            device["online"] = json!(false);
            device["last_seen_ms"] = json!(LAST_SEEN);
        } else if device["account_device"] == f.phone.to_hex() {
            device["online"] = json!(true);
        }
    }
    assert_eq!(
        live["reply"],
        json!({"account_id": ACCOUNT, "live": true, "as_of_ms": RECEIVED_AT, "devices": devices})
    );
    cases.push(live);

    // The enrollment changes independently of the already stored signed list.
    f.change_account(OTHER_ACCOUNT, "22");
    let stale = call(
        &mut module,
        direct,
        "previous_accounts_list",
        "direct",
        request,
        FrameType::Error,
    )
    .await;
    assert_eq!(stale["error"], waiting["error"]);
    cases.push(stale);

    let samples = json!({"version": "account-devices-v1", "cases": cases});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    let sums = format!("{:x}  cases.json\n", sha2::Sha256::digest(bytes.as_bytes()));
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    if let Some(output) = std::env::var_os("ACCOUNT_DEVICES_V1_VECTOR_OUTPUT") {
        let directory = root.join(output);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("cases.json"), &bytes).unwrap();
        std::fs::write(directory.join("SHA256SUMS"), &sums).unwrap();
        return;
    }
    let published = root.join("test-vectors/account-devices-v1");
    assert_eq!(
        std::fs::read(published.join("cases.json")).unwrap(),
        bytes.as_bytes()
    );
    assert_eq!(
        std::fs::read_to_string(published.join("SHA256SUMS")).unwrap(),
        sums
    );
}
