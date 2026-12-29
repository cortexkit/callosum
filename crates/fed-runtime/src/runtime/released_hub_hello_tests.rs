// Frozen hub portion of the v0.1.10 peer reader (4aed24d0effdf8f1393bae4e40b3f309bbfd53a3).
//
// `crates/fed-core/src/frame.rs`: the hello branch's named `hub` lookup,
// `HelloHeader::announcement`'s hub validation, and the hub wire decoders.
// This takes a plaintext hello header and projects only its hub announcement;
// common negotiation fields are outside the projection. It uses the shared
// strict JSON primitive and value types, not the current hello or hub reader.
//
// `crates/fed-store/src/store/hub.rs`: `read`, `write`, and `merge`, using a
// real store's hub tables. The return value reports only success or failure:
// the fixture has no watches, sessions, notices or log sinks to update.

use fed_core::frame::{HubAnnouncement, HubChoice, HubPin};
use fed_core::identity::PublicKey;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

pub(super) fn announcement(bytes: &[u8]) -> Result<Option<HubAnnouncement>, &'static str> {
    let doc = fed_core::strict_json::parse(bytes).map_err(|_| "invalid JSON")?;
    if doc.get("type").and_then(Value::as_str) != Some("hello") {
        return Err("expected a hello");
    }
    doc.get("hub")
        .map(|value| hub_from_wire(value).ok_or("fed_limits_unsupported"))
        .transpose()
}

fn valid_machine_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_decimal_version(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let parsed: u64 = text.parse().ok()?;
    i64::try_from(parsed).ok()?;
    Some(parsed)
}

fn hub_from_wire(value: &Value) -> Option<HubAnnouncement> {
    let object = value.as_object()?;
    if object.len() != 1 + usize::from(object.contains_key("pin")) {
        return None;
    }
    let choice = object.get("choice")?.as_object()?;
    let kind = choice.get("kind")?.as_str()?;
    let fingerprint = match kind {
        "computer" => {
            let fingerprint = choice.get("fingerprint")?.as_str()?;
            if !valid_machine_id(fingerprint) || choice.len() != 4 {
                return None;
            }
            Some(fingerprint.to_string())
        }
        "none" | "hosted" if choice.len() == 3 => None,
        _ => return None,
    };
    let generation = parse_decimal_version(choice.get("generation")?)?;
    let set_by = choice.get("set_by")?.as_str()?;
    if !valid_machine_id(set_by) {
        return None;
    }
    let pin = match object.get("pin") {
        Some(value) => Some(pin_from_wire(value)?),
        None => None,
    };
    Some(HubAnnouncement {
        choice: HubChoice {
            kind: kind.into(),
            fingerprint,
            generation,
            set_by: set_by.into(),
        },
        pin,
    })
}

fn pin_from_wire(value: &Value) -> Option<HubPin> {
    let object = value.as_object()?;
    if object.len() != 2 {
        return None;
    }
    let spki_sha256 = object.get("spki_sha256")?.as_str()?;
    if spki_sha256.len() != 64
        || !spki_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let leaf_port = u16::try_from(object.get("leaf_port")?.as_u64()?).ok()?;
    (leaf_port != 0).then(|| HubPin {
        spki_sha256: spki_sha256.into(),
        leaf_port,
    })
}

const RESTARTED_GENERATION: u64 = 1_000_000_000;
const MAX_STEP_AFTER_RESTART: u64 = 1_000_000;

pub(super) fn merge(
    conn: &Connection,
    sender: PublicKey,
    incoming: Option<&HubAnnouncement>,
) -> rusqlite::Result<()> {
    let key = sender.to_hex();
    let already_joined: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM hub_joined WHERE peer_key_hex = ?1)",
        [&key],
        |row| row.get(0),
    )?;
    let incoming = incoming.filter(|hub| hub.choice.kind != "hosted");
    let old = read(conn)?;
    let known = old.as_ref().map_or(0, |hub| hub.choice.generation);
    let is_too_far = known >= RESTARTED_GENERATION
        && incoming.is_some_and(|hub| {
            hub.choice.generation.saturating_sub(known) > MAX_STEP_AFTER_RESTART
        });
    if !already_joined {
        let Some(fingerprint) = incoming.and_then(|hub| hub.choice.fingerprint.as_deref()) else {
            conn.execute(
                "DELETE FROM hub_peer_choices WHERE peer_key_hex = ?1",
                [&key],
            )?;
            return Ok(());
        };
        if old
            .as_ref()
            .is_some_and(|hub| hub.choice.fingerprint.as_deref() != Some(fingerprint))
        {
            conn.execute(
                "INSERT INTO hub_peer_choices (peer_key_hex, fingerprint) VALUES (?1, ?2)
                 ON CONFLICT(peer_key_hex) DO UPDATE SET fingerprint = excluded.fingerprint",
                [&key, fingerprint],
            )?;
            return Ok(());
        }
        if !is_too_far {
            conn.execute("INSERT INTO hub_joined (peer_key_hex) VALUES (?1)", [&key])?;
        }
        conn.execute(
            "DELETE FROM hub_peer_choices WHERE peer_key_hex = ?1",
            [&key],
        )?;
    }
    let Some(incoming) = incoming else {
        return Ok(());
    };
    if is_too_far {
        return Ok(());
    }
    let mut next = match &old {
        Some(old) if !supersedes(&incoming.choice, &old.choice) => old.clone(),
        Some(old)
            if old.choice.fingerprint.is_some()
                && old.choice.fingerprint == incoming.choice.fingerprint =>
        {
            HubAnnouncement {
                choice: incoming.choice.clone(),
                pin: old.pin.clone(),
            }
        }
        _ => HubAnnouncement {
            choice: incoming.choice.clone(),
            pin: None,
        },
    };
    if next.choice.fingerprint.as_deref() == Some(sender.fingerprint().as_str())
        && incoming.choice.fingerprint == next.choice.fingerprint
    {
        next.pin = incoming.pin.clone();
    }
    if old.as_ref() != Some(&next) {
        write(conn, &next)?;
    }
    Ok(())
}

// For equal generations, the lexicographically smaller setter wins in this release.
fn supersedes(incoming: &HubChoice, old: &HubChoice) -> bool {
    incoming.generation > old.generation
        || (incoming.generation == old.generation && incoming.set_by < old.set_by)
}

fn read(conn: &Connection) -> rusqlite::Result<Option<HubAnnouncement>> {
    conn.query_row(
        "SELECT kind, fingerprint, generation, set_by, spki_sha256, leaf_port FROM hub WHERE singleton = 1",
        [],
        |row| {
            let spki: Option<String> = row.get(4)?;
            let generation: i64 = row.get(2)?;
            Ok(HubAnnouncement {
                choice: HubChoice {
                    kind: row.get(0)?, fingerprint: row.get(1)?,
                    generation: u64::try_from(generation)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(2, generation))?,
                    set_by: row.get(3)?,
                },
                pin: match spki {
                    Some(spki_sha256) => Some(HubPin { spki_sha256, leaf_port: row.get(5)? }),
                    None => None,
                },
            })
        },
    ).optional()
}

fn write(conn: &Connection, hub: &HubAnnouncement) -> rusqlite::Result<()> {
    let generation = i64::try_from(hub.choice.generation)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    conn.execute(
        "INSERT INTO hub (singleton, kind, fingerprint, generation, set_by, spki_sha256, leaf_port)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(singleton) DO UPDATE SET
         kind = excluded.kind, fingerprint = excluded.fingerprint, generation = excluded.generation,
         set_by = excluded.set_by, spki_sha256 = excluded.spki_sha256, leaf_port = excluded.leaf_port,
         after_pairing = after_pairing AND fingerprint IS excluded.fingerprint
             AND generation = excluded.generation AND set_by = excluded.set_by",
        params![hub.choice.kind, hub.choice.fingerprint, generation,
            hub.choice.set_by, hub.pin.as_ref().map(|pin| &pin.spki_sha256),
            hub.pin.as_ref().map(|pin| pin.leaf_port)],
    )?;
    Ok(())
}
