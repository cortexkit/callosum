//! Service Connections as a guard: its recorded replies and reports, read by the
//! carrier's own readers.

use cortexkit_fleet_records::{KeyBook, Refusal};
use sha2::{Digest as _, Sha256};

use super::*;

const NOW_MS: u64 = 1_800_000_000_000;
const COMPUTER: &str = "0000000000000000000000000000000a";
const SUMS: &str =
    include_str!("../../../fed-module/tests/fixtures/plexus-fleet-guard-replies-v1/SHA256SUMS");

macro_rules! recorded {
    ($name:literal) => {
        read(
            concat!($name, ".json"),
            include_bytes!(concat!(
                "../../../fed-module/tests/fixtures/plexus-fleet-guard-replies-v1/",
                $name,
                ".json"
            )),
        )
    };
}

fn read(name: &str, bytes: &[u8]) -> Value {
    let digest = hex::encode(Sha256::digest(bytes));
    assert!(
        SUMS.contains(&format!("{digest}  {name}\n")),
        "{name} differs from the published checksum"
    );
    serde_json::from_slice(bytes).unwrap()
}

/// The key book that Service Connections had.
struct RecordedKeys(Value);

impl KeyBook for RecordedKeys {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        let row = self.0["devices"]
            .as_array()?
            .iter()
            .find(|row| row["fingerprint"] == fingerprint)?;
        Some(DeviceKey {
            public_key: decode(&row["public_key_b64url"]),
            registered_at_ms: row["registered_at_ms"].as_u64()?,
            removed_after: None,
        })
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

fn decode(text: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text.as_str().unwrap()).unwrap()
}

fn result(exchange: &Value) -> Value {
    super::super::guard_result(exchange["reply"].to_string().as_bytes()).unwrap()
}

#[test]
fn service_connections_takes_records_and_reports_on_them() {
    let keys = RecordedKeys(recorded!("keybook"));
    let mut seq = 0;
    let mut delivered = Vec::new();
    for (exchange, refusal, states) in [
        (recorded!("record-deliver-grant"), None, &["applied"][..]),
        (recorded!("record-deliver-repeat"), None, &["applied"]),
        (
            recorded!("record-deliver-revoke"),
            None,
            &["removed", "applied"],
        ),
        // The carrier holds this one back itself until it knows the signer.
        (
            recorded!("record-deliver-unknown-signer"),
            Some(Refusal::SignerUnknown),
            &["waiting"],
        ),
    ] {
        let container = decode(&exchange["request"]["params"]["container_b64url"]);
        let context = Context {
            fleet_id: "fleet-example",
            machine_id: COMPUTER,
            expected_kinds: PERMISSIONS,
            now_ms: NOW_MS,
            keys: &keys,
            first_apply: false,
        };
        let record = match (prefilter(&container, context).0, refusal) {
            (Decision::Deliver(record), None) => record,
            (Decision::Hold(held), Some(refusal)) if held == refusal => {
                super::super::protocol::decode_any(&container).unwrap()
            }
            (decision, _) => panic!("{decision:?}"),
        };
        assert_eq!(Meta::from_record(&record).unwrap().issuer, "plexus");
        assert_eq!(result(&exchange), json!({}));

        let reports = exchange["plexus_then_calls"].as_array().unwrap();
        assert_eq!(reports.len(), states.len());
        for (call, state) in reports.iter().zip(states) {
            assert_eq!(call["method"], super::super::management::REPORT);
            let report: ReportRequest =
                super::super::management::params(call.to_string().as_bytes())
                    .unwrap_or_else(|_| panic!("{call}"));
            assert_eq!(serde_json::to_value(report.state).unwrap(), *state);
            assert_eq!(report.seq, seq + 1);
            seq = report.seq;
            delivered.push((
                Meta::from_record(&record).unwrap().id.to_owned(),
                fingerprint(&record.canonical_bytes().unwrap()),
            ));
            assert!(
                delivered.contains(&(report.record_id, report.record_digest)),
                "{call}"
            );
        }
    }
}

#[test]
fn service_connections_shows_what_it_holds_in_pages() {
    let containers = |exchange: &Value| -> Vec<Vec<u8>> {
        result(exchange)["containers_b64url"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| decode_held(entry).unwrap().0)
            .collect()
    };
    assert!(containers(&recorded!("records-held-empty")).is_empty());
    let whole = containers(&recorded!("records-held-one-page"));
    let sent = [
        recorded!("record-deliver-grant"),
        recorded!("record-deliver-revoke"),
        recorded!("record-deliver-unknown-signer"),
    ]
    .map(|exchange| decode(&exchange["request"]["params"]["container_b64url"]));
    assert_eq!(whole, sent);

    let (first, second) = (
        recorded!("records-held-page-1"),
        recorded!("records-held-page-2"),
    );
    let cursor = &result(&first)["next_cursor"];
    assert_eq!(second["request"]["params"], json!({"cursor": cursor}));
    assert!(result(&second).get("next_cursor").is_none());
    assert_eq!([containers(&first), containers(&second)].concat(), whole);
}

#[test]
fn service_connections_hears_that_it_has_all_records() {
    let exchange = recorded!("records-caught-up");
    assert_eq!(
        exchange["request"],
        json!({"method": "fleet.records_caught_up",
            "params": {"fleet_id": "fleet-example", "through": 7}})
    );
    assert_eq!(result(&exchange), json!({}));
}

/// Its calls for a "Don't allow" that counts on all computers. Its `rules.add`
/// samples and the page that shows the rule don't concern the carrier.
#[test]
fn service_connections_asks_for_the_signature_of_a_dont_allow() {
    let recorded: Value = serde_json::from_str(include_str!(
        "../../../fed-module/tests/fixtures/plexus-shared-dont-allow-writing-v1/fleet-deny-sign.json"
    ))
    .unwrap();
    let calls = recorded["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 2);
    for call in calls {
        assert_eq!(call["method"], super::super::management::DENY_SIGN);
        let request: super::super::management::DenyRequest =
            super::super::management::params(call.to_string().as_bytes())
                .unwrap_or_else(|_| panic!("{call}"));
        let payload = URL_SAFE_NO_PAD.decode(&request.payload_b64url).unwrap();
        let (record, id) = super::super::protocol::check_deny(
            &request.record,
            &payload,
            "plexus",
            COMPUTER,
            "fleet-example",
            NOW_MS,
        )
        .unwrap();
        assert_eq!(id, call["params"]["record"]["id"]);
        assert!(matches!(record, Record::Deny(_)));
    }
}

/// Service Connections says this until it has asked for all records once.
#[test]
fn a_refusal_names_the_guards_reason() {
    for (reply, reason) in [
        (
            json!({"error": {"code": "resync_pending", "message": "…"}}),
            "fleet guard refused: resync_pending",
        ),
        (
            json!({"result": {"error": {"code": "resync_pending"}}}),
            "fleet guard refused: resync_pending",
        ),
        (
            json!({"error": {"code": "Not a code"}}),
            "fleet guard did not return a result",
        ),
        (json!({"result": []}), "fleet guard did not return a result"),
    ] {
        let refused = super::super::guard_result(reply.to_string().as_bytes()).unwrap_err();
        assert_eq!(refused.to_string(), reason, "{reply}");
    }
}
