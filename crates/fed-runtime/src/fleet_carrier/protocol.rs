use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{
    self as records, fingerprint,
    result::{ResultRecord, State},
    Computers, Context, Kind, Record, Refusal, Signer,
};
use serde::Deserialize;
use serde_json::value::RawValue;

pub(super) use fed_base::fleet_carrier::lacks_deny;

use super::{FleetLease, DENY, GRANT, LIFT, REVOKE, SETTING};

pub(super) const PERMISSIONS: &[Kind] = &[
    Kind::Grant,
    Kind::Revoke,
    Kind::Setting,
    Kind::Deny,
    Kind::DenyLift,
];
pub(super) const CLOCK_SKEW_MS: u64 = 300_000;

/// Whether a guard keeps records of this kind and puts them back on a hub that
/// lost them. Settings are not among them: a newer one replaces the old one.
pub(super) fn held_by_guards(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Grant | Kind::Revoke | Kind::Deny | Kind::DenyLift
    )
}

/// Whether a record of this kind ends or forbids a permission, or ends such a
/// ban. This computer keeps these for the whole group: a lost grant only leaves
/// a permission out, but without a lost revoke or deny one counts that mustn't.
pub(super) fn is_removal(kind: Kind) -> bool {
    matches!(kind, Kind::Revoke | Kind::Deny | Kind::DenyLift)
}

/// Whether the record under this key of the bucket is one that guards keep.
pub(super) fn key_held_by_guards(key: &str) -> bool {
    ["grant.", "revoke.", "deny.", "lift."]
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

/// Whether a record under this key of the bucket takes a permission away, as far as the key
/// says it.
pub(super) fn key_takes_away(key: &str) -> bool {
    ["revoke.", "deny."]
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

pub(super) fn is_known_kind(kind: &str) -> bool {
    [GRANT, REVOKE, SETTING, DENY, LIFT].contains(&kind)
}

/// The kind that a container names whose form this version doesn't know, given the code with
/// which the library refused it. `None` if something else is wrong with it, if it is no such
/// container at all, or if it is of another group.
pub(super) fn unread_kind(refusal: &str, lease: &FleetLease, container: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Outer {
        record: Head,
    }
    #[derive(Deserialize)]
    struct Head {
        kind: String,
        fleet_id: Option<serde_json::Value>,
    }
    let is_form =
        refusal == Refusal::KindUnexpected.code() || refusal == Refusal::RecordInvalid.code();
    if !is_form || container.len() > records::MAX_CONTAINER_BYTES {
        return None;
    }
    let Outer { record } = serde_json::from_slice(container).ok()?;
    let is_other_group = record
        .fleet_id
        .as_ref()
        .and_then(serde_json::Value::as_str)
        .is_some_and(|fleet| fleet != lease.id);
    // The kind goes into the log, so only a name of the usual form is taken over.
    let is_name = (1..=64).contains(&record.kind.len())
        && record
            .kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_./".contains(&b));
    (!is_other_group).then(|| if is_name { record.kind } else { "other".into() })
}

/// Whether the answer says that this computer wants the person's check for a
/// grant that was signed by a tap.
fn needs_check(answer: &ResultRecord) -> bool {
    answer.state == State::Waiting && answer.reason.as_deref() == Some("needs_check")
}

/// Whether a record of this kind can have this answer. The library can't check
/// it, because a result doesn't say what kind of record it answers.
pub(super) fn fits_kind(answer: &ResultRecord, kind: Kind) -> bool {
    (kind == Kind::DenyLift || !lacks_deny(answer)) && (kind == Kind::Grant || !needs_check(answer))
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Decision {
    Deliver(Record),
    Ignore(Refusal),
    Hold(Refusal),
    Drop(Refusal),
}

/// Whether the guard gets this record. A grant that a device signed by a tap goes
/// to the guard like any other: only the guard knows whether a tap is enough for
/// this permission on this computer.
pub(super) fn prefilter(container: &[u8], context: Context<'_>) -> (Decision, Option<Vec<u8>>) {
    let context = Context {
        first_apply: false,
        ..context
    };
    let checked = match records::verify(container, &context) {
        // For any other kind this says "signer form refused", whoever signed it.
        // The signer can still become known, so the record is held.
        Err(Refusal::SignerUnknown) => match records::verify_tapped(container, &context) {
            Err(Refusal::SignerFormRefused) => Err(Refusal::SignerUnknown),
            tapped => tapped,
        },
        checked => checked,
    };
    let decision = match checked {
        Ok(verified) => return (Decision::Deliver(verified.record), verified.payload),
        Err(reason @ (Refusal::FleetMismatch | Refusal::NotAddressed)) => Decision::Ignore(reason),
        Err(reason @ (Refusal::SignerUnknown | Refusal::IssuedInFuture)) => Decision::Hold(reason),
        Err(reason) => Decision::Drop(reason),
    };
    (decision, None)
}

pub(super) fn decode_record(container: &[u8]) -> Option<Record> {
    decode_any(container).filter(|record| record.kind() != Kind::Result)
}

/// Device and tap signatures name a fingerprint. A computer signature names a box instead.
pub(super) fn device_signer(container: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Outer {
        signer: Signer,
    }
    let outer: Outer = serde_json::from_slice(container).ok()?;
    match outer.signer {
        Signer::Device { fingerprint } if id_hex(&fingerprint, 64) => Some(fingerprint),
        _ => None,
    }
}

/// A signed container from a guard's `containers_b64url`, with its record. `None`
/// for an entry that no container can have been.
pub(super) fn decode_held(entry: &serde_json::Value) -> Option<(Vec<u8>, Record)> {
    const MAX_TEXT: usize = (records::MAX_CONTAINER_BYTES * 4).div_ceil(3);
    let text = entry.as_str().filter(|text| text.len() <= MAX_TEXT)?;
    let container = URL_SAFE_NO_PAD.decode(text).ok()?;
    let record = decode_record(&container)?;
    Some((container, record))
}

pub(super) fn decode_any(container: &[u8]) -> Option<Record> {
    #[derive(Deserialize)]
    struct Outer<'a> {
        #[serde(borrow)]
        record: &'a RawValue,
    }
    if container.len() > records::MAX_CONTAINER_BYTES {
        return None;
    }
    let outer: Outer<'_> = serde_json::from_slice(container).ok()?;
    Record::decode(outer.record.get().as_bytes()).ok()
}

pub(super) struct Meta<'a> {
    pub id: &'a str,
    pub issuer: &'a str,
    pub fleet: &'a str,
    pub kind: &'static str,
    pub computers: Option<&'a Computers>,
    pub issued_at_ms: u64,
}

impl<'a> Meta<'a> {
    pub fn from_record(record: &'a Record) -> Option<Self> {
        Some(match record {
            Record::Grant(r) => Meta {
                id: &r.id,
                issuer: &r.issuer,
                fleet: &r.fleet_id,
                kind: GRANT,
                computers: Some(&r.computers),
                issued_at_ms: r.issued_at_ms,
            },
            Record::Revoke(r) => Meta {
                id: &r.id,
                issuer: &r.issuer,
                fleet: &r.fleet_id,
                kind: REVOKE,
                computers: Some(&r.computers),
                issued_at_ms: r.issued_at_ms,
            },
            Record::Setting(r) => Meta {
                id: &r.id,
                issuer: &r.issuer,
                fleet: &r.fleet_id,
                kind: SETTING,
                computers: None,
                issued_at_ms: r.issued_at_ms,
            },
            Record::Deny(r) => Meta {
                id: &r.id,
                issuer: &r.issuer,
                fleet: &r.fleet_id,
                kind: DENY,
                computers: Some(&r.computers),
                issued_at_ms: r.issued_at_ms,
            },
            Record::DenyLift(r) => Meta {
                id: &r.id,
                issuer: &r.issuer,
                fleet: &r.fleet_id,
                kind: LIFT,
                computers: Some(&r.computers),
                issued_at_ms: r.issued_at_ms,
            },
            _ => return None,
        })
    }

    pub fn addressed_to(&self, machine: &str) -> bool {
        match self.computers {
            Some(Computers::Listed(ids)) => ids.iter().any(|id| id == machine),
            _ => true,
        }
    }
}

pub(super) fn id_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn check_revoke(
    raw: &RawValue,
    issuer: &str,
    machine: &str,
    fleet: &str,
    now: u64,
) -> Result<(Record, String), &'static str> {
    check_own(raw, Kind::Revoke, issuer, machine, fleet, now)
}

/// Check a deny and its payload. A receiver drops a deny whose payload doesn't
/// fit, so such a one is refused here, where the guard can still hear of it.
pub(super) fn check_deny(
    raw: &RawValue,
    payload: &[u8],
    issuer: &str,
    machine: &str,
    fleet: &str,
    now: u64,
) -> Result<(Record, String), &'static str> {
    let (record, id) = check_own(raw, Kind::Deny, issuer, machine, fleet, now)?;
    let Record::Deny(deny) = &record else {
        return Err("kind_unexpected");
    };
    let canonical = serde_json::from_slice::<serde_json::Value>(payload)
        .is_ok_and(|value| serde_jcs::to_vec(&value).is_ok_and(|jcs| jcs == payload));
    if !canonical {
        return Err("payload_not_canonical");
    }
    if fingerprint(payload) != deny.payload_digest {
        return Err("payload_digest_mismatch");
    }
    // The library doesn't publish its limit for payloads. Everything else that
    // a container needs was checked above.
    let signer = Signer::Computer {
        box_id: machine.into(),
    };
    records::encode_container(&record, &signer, &[0; 64], Some(payload))
        .map_err(|_| "payload_too_large")?;
    Ok((record, id))
}

/// Check a record that the calling guard wants this computer to sign.
fn check_own(
    raw: &RawValue,
    kind: Kind,
    issuer: &str,
    machine: &str,
    fleet: &str,
    now: u64,
) -> Result<(Record, String), &'static str> {
    let record = Record::decode(raw.get().as_bytes()).map_err(|e| e.code())?;
    let meta = Meta::from_record(&record)
        .filter(|_| record.kind() == kind)
        .ok_or("kind_unexpected")?;
    if meta.issuer != issuer {
        return Err("issuer_mismatch");
    }
    if meta.fleet != fleet {
        return Err("fleet_mismatch");
    }
    let own = match meta.computers {
        Some(Computers::Fleet) => true,
        Some(Computers::Listed(ids)) => ids.as_slice() == [machine],
        None => false,
    };
    if !own {
        return Err("not_addressed");
    }
    if meta.issued_at_ms > now.saturating_add(CLOCK_SKEW_MS) {
        return Err("issued_in_future");
    }
    if !id_hex(machine, 32) {
        return Err("signer_form_refused");
    }
    let id = meta.id.to_owned();
    Ok((record, id))
}
