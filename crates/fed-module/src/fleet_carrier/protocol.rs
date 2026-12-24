use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{self as records, Computers, Context, Kind, Record, Refusal};
use serde::Deserialize;
use serde_json::value::RawValue;

use super::{GRANT, REVOKE, SETTING};

pub(super) const PERMISSIONS: &[Kind] = &[Kind::Grant, Kind::Revoke, Kind::Setting];
pub(super) const CLOCK_SKEW_MS: u64 = 300_000;

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Decision {
    Deliver(Record),
    Ignore(Refusal),
    Hold(Refusal),
    Drop(Refusal),
}

pub(super) fn prefilter(container: &[u8], context: Context<'_>) -> (Decision, Option<Vec<u8>>) {
    let decision = match records::verify(
        container,
        &Context {
            first_apply: false,
            ..context
        },
    ) {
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
    let record = Record::decode(raw.get().as_bytes()).map_err(|e| e.code())?;
    let Record::Revoke(revoke) = &record else {
        return Err("kind_unexpected");
    };
    if revoke.issuer != issuer {
        return Err("issuer_mismatch");
    }
    if revoke.fleet_id != fleet {
        return Err("fleet_mismatch");
    }
    if !matches!(&revoke.computers, Computers::Fleet)
        && !matches!(&revoke.computers, Computers::Listed(ids) if ids.as_slice() == [machine])
    {
        return Err("not_addressed");
    }
    if revoke.issued_at_ms > now.saturating_add(CLOCK_SKEW_MS) {
        return Err("issued_in_future");
    }
    if !id_hex(machine, 32) {
        return Err("signer_form_refused");
    }
    let id = revoke.id.clone();
    Ok((record, id))
}
