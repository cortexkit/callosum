use super::*;
use crate::store::removal_other::{
    RemovalOtherEntry as Entry, RemovalOtherEntryKind as Kind, RemovalOtherKeys as Keys,
    RemovalOtherRoster as Roster, RemovalOtherScope as Scope, RemovalOtherSet as Set,
    RemovalOtherSignIn, RemovalOtherTarget,
};

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const CHALLENGE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
const DEADLINE: u64 = 1_893_456_000_000;

fn review_fixture() -> (RemovalOtherOperation, Set) {
    let set = Set {
        scope: Scope::Account,
        entries: [
            (
                Roster::Rendezvous,
                "31".repeat(32),
                Kind::Computer,
                Some("Target"),
            ),
            (
                Roster::Machine,
                "01ARZ3NDEKTSV4RRFFQ69G5FAW".into(),
                Kind::Computer,
                None,
            ),
            (
                Roster::Rendezvous,
                "61".repeat(32),
                Kind::Phone,
                Some("Pocket"),
            ),
            (
                Roster::Rendezvous,
                "62".repeat(32),
                Kind::Connection,
                Some("Desk link"),
            ),
            (Roster::Rendezvous, "63".repeat(32), Kind::Connection, None),
        ]
        .into_iter()
        .map(|(roster, device_id, kind, name)| Entry {
            roster,
            device_id,
            kind,
            name: name.map(str::to_owned),
        })
        .collect(),
    };
    let op = RemovalOtherOperation {
        claim: RemovalOtherClaim {
            id: format!("{:032x}", 400),
            attempt_id: "abcdef0123456789".into(),
            app: "alfonso-desktop".into(),
            method: "passkey".into(),
            actor: Keys {
                x25519_pubkey_hex: "77".repeat(32),
                ed25519_pubkey_hex: "55".repeat(32),
            },
            target: RemovalOtherTarget {
                keys: Keys {
                    x25519_pubkey_hex: "31".repeat(32),
                    ed25519_pubkey_hex: "22".repeat(32),
                },
                enrollment_id: ACCOUNT.into(),
                kind: RemovalOtherKind::Computer,
            },
        },
        sign_in: RemovalOtherSignIn {
            account_id: ACCOUNT.into(),
            token_id: "test".into(),
            token_version: "1".into(),
        },
        revision: 1,
        step: RemovalOtherStep::Review {
            proof_expires_at_ms: DEADLINE,
            current: None,
        },
        time: RemovalOtherTime {
            service_time_ms: 0,
            correction_ms: 0,
        },
        schedules: Default::default(),
        approval_generation: Some("7".into()),
        last_approver_warning: false,
        account_left: false,
        finished_at_ms: None,
    };
    (op, set)
}

#[test]
fn removal_other_review_has_independent_canonical_bytes_and_digest() {
    // Python's compact sorted-key JSON and hashlib generated these ASCII fixtures.
    const BEFORE_WARNING: &str = concat!(
        r#"{"account":"01ARZ3NDEKTSV4RRFFQ69G5FAV","actor":{"#,
        r#""ed25519_pubkey_hex":"5555555555555555555555555555555555555555555555555555555555555555","#,
        r#""x25519_pubkey_hex":"7777777777777777777777777777777777777777777777777777777777777777"},"#,
        r#""challenge_id":"01ARZ3NDEKTSV4RRFFQ69G5FAX","entries":["#,
        r#"{"device_id":"3131313131313131313131313131313131313131313131313131313131313131","kind":"computer","name":"Target","roster":"rendezvous"},"#,
        r#"{"device_id":"01ARZ3NDEKTSV4RRFFQ69G5FAW","kind":"computer","roster":"machine"},"#,
        r#"{"device_id":"6161616161616161616161616161616161616161616161616161616161616161","kind":"phone","name":"Pocket","roster":"rendezvous"},"#,
        r#"{"device_id":"6262626262626262626262626262626262626262626262626262626262626262","kind":"connection","name":"Desk link","roster":"rendezvous"},"#,
        r#"{"device_id":"6363636363636363636363636363636363636363636363636363636363636363","kind":"connection","roster":"rendezvous"}],"#,
        r#""expires_at_ms":1893456000000,"#,
    );
    const AFTER_WARNING: &str = concat!(
        r#""operation_id":"00000000000000000000000000000190","scope":"account","target":{"#,
        r#""ed25519_pubkey_hex":"2222222222222222222222222222222222222222222222222222222222222222","#,
        r#""enrollment_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","kind":"computer","#,
        r#""x25519_pubkey_hex":"3131313131313131313131313131313131313131313131313131313131313131"}}"#,
    );
    let (op, set) = review_fixture();
    for (warning, member, digest) in [
        (
            false,
            "",
            "44158f2bfe7d76b312518d9d27f5de93db64b0ce617a5afae4f3d70feb282fe4",
        ),
        (
            true,
            r#""last_approver_warning":true,"#,
            "edbdc81fe6c4fc7150ae4d12c1ed24541e5bd33cfda4c23a1ec3148e3634c3a1",
        ),
    ] {
        let expected = format!("{BEFORE_WARNING}{member}{AFTER_WARNING}");
        assert_eq!(
            review_bytes(&op, CHALLENGE, DEADLINE, &set, warning),
            expected.as_bytes()
        );
        assert_eq!(
            review_value(&op, CHALLENGE, DEADLINE, &set, warning),
            digest
        );
    }
}
