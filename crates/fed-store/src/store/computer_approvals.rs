//! Durable decisions to add computers, independent of the exchange that produced them.

use super::{introduce::Pins, *};
use crate::android_proof::CheckedProof;
use fed_core::app_attest::{AttestedKey, Environment};

// The decision can name up to 50 computers in addition to the approver.
const MAX_DEVICES: usize = 51;
const MAX_WAITING: usize = 200;
const MAX_ROWS: usize = 2_000;
const DAY_MS: u64 = 86_400_000;
const RETAIN_MS: u64 = 60 * DAY_MS;

macro_rules! words {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub fn as_str(self) -> &'static str { match self { $(Self::$variant => $text),+ } }
            fn parse(text: &str) -> rusqlite::Result<Self> {
                match text {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(rusqlite::Error::InvalidQuery),
                }
            }
        }
    };
}

words!(ApprovalDeviceClass { Computer => "computer", Phone => "phone" });
words!(ApprovalReason {
    Account => "account", Person => "person", Accept => "accept", Time => "time", Expired => "expired",
    Ended => "ended", Removed => "removed", Changed => "changed",
    MachineAlreadyPaired => "machine_already_paired", Declined => "declined",
    Cancelled => "cancelled",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalSource {
    ExchangeNew,
    ExchangeApprover,
    Statement { approver_generation: u64 },
}

impl ApprovalSource {
    fn fields(self) -> rusqlite::Result<(&'static str, Option<i64>)> {
        Ok(match self {
            Self::ExchangeNew => ("exchange_new", None),
            Self::ExchangeApprover => ("exchange_approver", None),
            Self::Statement {
                approver_generation,
            } => ("statement", Some(sql_integer(approver_generation)?)),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalPhoneProof {
    AppAttest(AttestedKey),
    Android(CheckedProof),
}

impl ApprovalPhoneProof {
    fn fields(&self) -> rusqlite::Result<(&'static str, Vec<u8>)> {
        match self {
            Self::AppAttest(key) => {
                let kind = match key.environment {
                    Environment::Production => "app_attest_production",
                    Environment::Development => "app_attest_development",
                };
                let mut bytes = key.public_key.to_vec();
                bytes.extend(key.counter.to_be_bytes());
                Ok((kind, bytes))
            }
            Self::Android(proof) => serde_json::to_vec(proof)
                .map(|bytes| ("android", bytes))
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error))),
        }
    }

    fn read(kind: &str, bytes: &[u8]) -> rusqlite::Result<Self> {
        let invalid = |_| rusqlite::Error::InvalidQuery;
        if kind == "android" {
            return serde_json::from_slice(bytes)
                .map(Self::Android)
                .map_err(invalid);
        }
        let environment = match kind {
            "app_attest_production" => Environment::Production,
            "app_attest_development" => Environment::Development,
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        let (key, counter) = bytes
            .split_at_checked(65)
            .ok_or(rusqlite::Error::InvalidQuery)?;
        Ok(Self::AppAttest(AttestedKey {
            public_key: key.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?,
            counter: u32::from_be_bytes(
                counter
                    .try_into()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
            ),
            environment,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalDevice {
    pub key: PublicKey,
    pub class: ApprovalDeviceClass,
    pub ed25519: Option<[u8; 32]>,
    /// The account service checks this key before admitting the enrollment.
    /// Peer trust compares the two Connected Devices keys, not this vault key.
    pub machine_key: Option<[u8; 32]>,
    pub machine_id: Option<MachineId>,
    pub name: String,
    pub enrollment_id: Option<String>,
    pub replaces: Option<PublicKey>,
    pub phone_proof: Option<ApprovalPhoneProof>,
}

/// A checked exchange or statement, not an instruction from its carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerApproval {
    pub id: [u8; 16],
    pub run: [u8; 32],
    /// The account id and signing key, in the signed device list's binding form.
    pub account_binding: String,
    pub request: Option<String>,
    pub approver: PublicKey,
    pub approver_name: String,
    pub approver_class: ApprovalDeviceClass,
    pub source: ApprovalSource,
    pub effective_after_ms: u64,
    pub devices: Vec<ApprovalDevice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalState {
    Waiting(ApprovalReason),
    Granted,
    Refused(ApprovalReason),
}

impl ApprovalState {
    fn fields(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Waiting(reason) => ("waiting", Some(reason.as_str())),
            Self::Granted => ("granted", None),
            Self::Refused(reason) => ("refused", Some(reason.as_str())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerApprovalRow {
    pub id: [u8; 16],
    pub device: PublicKey,
    pub name: String,
    pub allowed_by: String,
    pub received_ms: u64,
    pub effective_ms: u64,
    pub expires_ms: u64,
    pub state: ApprovalState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveApproval {
    Stored(Vec<ComputerApprovalRow>),
    Changed,
    Capacity,
    Invalid,
}

pub enum SaveStatement {
    Saved(SaveApproval),
    Refused(ApprovalReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalAcceptance {
    Accepted,
    AlreadyAccepted,
    Over,
}

struct Saved {
    row: ComputerApprovalRow,
    device: ApprovalDevice,
    run: [u8; 32],
    account_binding: String,
    request: Option<String>,
    own_enrollment_id: Option<String>,
    approver: PublicKey,
    approver_class: ApprovalDeviceClass,
    source: ApprovalSource,
    delay_ms: u64,
    pins: Option<(String, Pins)>,
    person_said_yes: bool,
    accepted: bool,
}

fn hex_bytes<const N: usize>(text: &str) -> rusqlite::Result<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes).map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(bytes)
}

fn ulid(text: &str) -> bool {
    fed_core::time::ulid_time_ms(text).is_some()
}

fn optional_key_column(
    row: &rusqlite::Row<'_>,
    column: &str,
) -> rusqlite::Result<Option<PublicKey>> {
    row.get::<_, Option<String>>(column)?
        .map(|hex| PublicKey::from_hex(&hex).map_err(|_| rusqlite::Error::InvalidQuery))
        .transpose()
}

fn unsigned_column(row: &rusqlite::Row<'_>, column: &str) -> rusqlite::Result<u64> {
    sql_unsigned(row, row.as_ref().column_index(column)?)
}

pub(super) fn display_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ComputerApprovalRow> {
    let reason = || ApprovalReason::parse(&row.get::<_, String>("reason")?);
    let state = match row.get::<_, String>("state")?.as_str() {
        "waiting" => ApprovalState::Waiting(reason()?),
        "refused" => ApprovalState::Refused(reason()?),
        "granted" => ApprovalState::Granted,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(ComputerApprovalRow {
        id: hex_bytes(&row.get::<_, String>("approval_id")?)?,
        device: optional_key_column(row, "device_key")?.ok_or(rusqlite::Error::InvalidQuery)?,
        name: row.get("name")?,
        allowed_by: row.get("approver_name")?,
        received_ms: unsigned_column(row, "received_ms")?,
        effective_ms: unsigned_column(row, "effective_ms")?,
        expires_ms: unsigned_column(row, "expires_ms")?,
        state,
    })
}

fn saved_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Saved> {
    let display = display_row(row)?;
    let bytes = |column| {
        row.get::<_, Option<String>>(column)?
            .as_deref()
            .map(hex_bytes)
            .transpose()
    };
    let source = match row.get::<_, String>("source")?.as_str() {
        "exchange_new" => ApprovalSource::ExchangeNew,
        "exchange_approver" => ApprovalSource::ExchangeApprover,
        "statement" => ApprovalSource::Statement {
            approver_generation: unsigned_column(row, "approver_generation")?,
        },
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let proof = row
        .get::<_, Option<String>>("proof_kind")?
        .map(|kind| ApprovalPhoneProof::read(&kind, &row.get::<_, Vec<u8>>("proof_key")?))
        .transpose()?;
    Ok(Saved {
        device: ApprovalDevice {
            key: display.device,
            class: ApprovalDeviceClass::parse(&row.get::<_, String>("device_class")?)?,
            ed25519: bytes("ed25519")?,
            machine_key: bytes("machine_key")?,
            machine_id: row
                .get::<_, Option<String>>("machine_id")?
                .as_deref()
                .map(MachineId::parse)
                .transpose()
                .map_err(|_| rusqlite::Error::InvalidQuery)?,
            name: display.name.clone(),
            enrollment_id: row.get("enrollment_id")?,
            replaces: optional_key_column(row, "replaces")?,
            phone_proof: proof,
        },
        row: display,
        run: hex_bytes(&row.get::<_, String>("run")?)?,
        account_binding: row.get("account_binding")?,
        request: row.get("request")?,
        own_enrollment_id: row.get("own_enrollment_id")?,
        approver: optional_key_column(row, "approver_key")?.ok_or(rusqlite::Error::InvalidQuery)?,
        approver_class: ApprovalDeviceClass::parse(&row.get::<_, String>("approver_class")?)?,
        source,
        delay_ms: unsigned_column(row, "delay_ms")?,
        pins: match row.get("pinned_ed25519")? {
            None => None,
            Some(ed25519) => Some((
                ed25519,
                Pins {
                    enrollment_id: row.get("pinned_enrollment_id")?,
                    lineage: row.get("pinned_lineage")?,
                    roster_version: unsigned_column(row, "pinned_roster_version")?,
                },
            )),
        },
        person_said_yes: row.get("person_said_yes")?,
        accepted: row.get::<_, Option<i64>>("accepted_ms")?.is_some(),
    })
}

fn valid(approval: &ComputerApproval, own: PublicKey) -> bool {
    use ApprovalDeviceClass::{Computer, Phone};
    use ApprovalSource::{ExchangeApprover, ExchangeNew, Statement};

    let mut keys = BTreeSet::new();
    let mut machine_ids = BTreeSet::new();
    if approval.devices.is_empty()
        || approval.devices.len() > MAX_DEVICES
        || !matches!(approval.effective_after_ms, 0 | 600_000)
        || approval.account_binding.is_empty()
        || !approval.request.as_deref().is_none_or(ulid)
        || !approval.devices.iter().all(|device| {
            let class_fields = match device.class {
                Computer => {
                    device
                        .machine_id
                        .as_ref()
                        .is_some_and(|id| machine_ids.insert(id.as_str()))
                        && device.phone_proof.is_none()
                }
                Phone => {
                    approval.source == ExchangeNew
                        && device.key == approval.approver
                        && device.machine_id.is_none()
                        && device.replaces.is_none()
                }
            };
            class_fields
                && device.key != own
                && keys.insert(device.key.to_hex())
                && device.enrollment_id.as_deref().is_none_or(ulid)
                && device.replaces != Some(device.key)
        })
    {
        return false;
    }
    match approval.source {
        ExchangeNew => approval.devices.iter().any(|device| {
            device.key == approval.approver
                && device.class == approval.approver_class
                && device.ed25519.is_some()
        }),
        ExchangeApprover | Statement { .. } => {
            let device = &approval.devices[0];
            approval.devices.len() == 1
                && device.class == Computer
                && device.ed25519.is_some()
                && device.machine_key.is_some()
                && approval.request.is_some()
                && device.enrollment_id.is_some()
                && match approval.source {
                    ExchangeApprover => {
                        approval.approver == own && approval.approver_class == Computer
                    }
                    _ => approval.approver != own && approval.approver_class == Phone,
                }
        }
    }
}

fn same_content(saved: &[Saved], approval: &ComputerApproval) -> bool {
    saved.len() == approval.devices.len()
        && saved.iter().all(|r| {
            r.run == approval.run
                && r.account_binding == approval.account_binding
                && r.request == approval.request
                && r.approver == approval.approver
                && (matches!(approval.source, ApprovalSource::Statement { .. })
                    || r.row.allowed_by == approval.approver_name)
                && r.approver_class == approval.approver_class
                && r.source == approval.source
                && r.delay_ms == approval.effective_after_ms
                && approval.devices.contains(&r.device)
        })
}

fn sweep_tx(tx: &rusqlite::Transaction<'_>, now: u64) -> rusqlite::Result<bool> {
    let Some(cutoff) = now.checked_sub(RETAIN_MS) else {
        return Ok(false);
    };
    // Keep an approval's rows together so replay can compare the whole list,
    // even if its devices finished at different times.
    Ok(tx.execute(
        "DELETE FROM computer_approvals WHERE approval_id IN (
            SELECT approval_id FROM computer_approvals GROUP BY approval_id
            HAVING COUNT(*) = COUNT(ended_ms) AND MAX(ended_ms) <= ?1
         )",
        [sql_integer(cutoff)?],
    )? != 0)
}

/// Whether a new device list can let an approval go on. An older list can't
/// name a computer that joined by an approval, because its enrollment id is the
/// approved request's. So an approval may be decided by the list that is there.
pub(super) fn any_waiting_conn(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM computer_approvals WHERE state = 'waiting')",
        [],
        |row| row.get(0),
    )
}

fn phone_can_approve(
    conn: &rusqlite::Connection,
    phone: PublicKey,
    generation: u64,
    phone_allowed: &impl Fn() -> Option<bool>,
) -> rusqlite::Result<bool> {
    let allowed = phone_allowed().ok_or(rusqlite::Error::InvalidQuery)?;
    Ok(allowed && statement_key(conn, phone, generation)?.is_some_and(|(_, key)| key.is_some()))
}

type StatementKey = (String, Option<[u8; 65]>);

fn statement_key(
    conn: &rusqlite::Connection,
    phone: PublicKey,
    generation: u64,
) -> rusqlite::Result<Option<StatementKey>> {
    let Some(pairing) = phone_statement_pairing(conn, phone, generation)? else {
        return Ok(None);
    };
    let key = super::consent_key::strong_phone_key_conn(conn, &phone.to_hex(), &pairing)?;
    Ok(Some((pairing, key)))
}

fn phone_statement_pairing(
    conn: &rusqlite::Connection,
    phone: PublicKey,
    generation: u64,
) -> rusqlite::Result<Option<String>> {
    let hex = phone.to_hex();
    if super::remote_pair::verified_generation(conn, phone, "phone")? != Some(generation)
        || introduce::held_after_restore(conn, &hex)?
        || cpair::device_pairing_ended_by_rejoin(conn, phone)?
    {
        return Ok(None);
    }
    let incarnation: String = conn.query_row(
        "SELECT incarnation FROM fed_identity WHERE id = 0",
        [],
        |r| r.get(0),
    )?;
    Ok(Some(super::consent_key::pairing_id(
        &incarnation,
        generation,
    )))
}

pub(super) fn save_rows_tx(
    tx: &rusqlite::Transaction<'_>,
    approval: &ComputerApproval,
    own: PublicKey,
    now: u64,
    phone_allowed: &impl Fn() -> Option<bool>,
) -> rusqlite::Result<(SaveApproval, bool)> {
    let id = hex::encode(approval.id);
    let swept = sweep_tx(tx, now)?;
    let saved = tx
        .prepare_cached(
            "SELECT * FROM computer_approvals WHERE approval_id = ?1 ORDER BY device_key",
        )?
        .query_map([&id], saved_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !saved.is_empty() {
        let result = if same_content(&saved, approval) {
            SaveApproval::Stored(saved.into_iter().map(|saved| saved.row).collect())
        } else {
            SaveApproval::Changed
        };
        return Ok((result, swept));
    }
    if !valid(approval, own) {
        return Ok((SaveApproval::Invalid, swept));
    }
    let (waiting, all): (usize, usize) = tx.query_row(
        "SELECT COUNT(*) FILTER (WHERE state = 'waiting'), COUNT(*) FROM computer_approvals",
        [],
        |r| Ok((sql_unsigned(r, 0)?, sql_unsigned(r, 1)?)),
    )?;
    if waiting + approval.devices.len() > MAX_WAITING || all + approval.devices.len() > MAX_ROWS {
        return Ok((SaveApproval::Capacity, swept));
    }

    let (source, generation) = approval.source.fields()?;
    let effective = now
        .checked_add(approval.effective_after_ms)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let lifetime = if matches!(approval.source, ApprovalSource::Statement { .. }) {
        7 * DAY_MS
    } else {
        DAY_MS
    };
    let expires = effective
        .checked_add(lifetime)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let state = match approval.source {
        ApprovalSource::ExchangeNew => ApprovalState::Waiting(ApprovalReason::Accept),
        ApprovalSource::Statement {
            approver_generation,
        } if !phone_can_approve(tx, approval.approver, approver_generation, phone_allowed)? => {
            ApprovalState::Refused(ApprovalReason::Ended)
        }
        _ => ApprovalState::Waiting(ApprovalReason::Account),
    };
    let person_said_yes = approval.source == ApprovalSource::ExchangeApprover;
    let mut result = Vec::with_capacity(approval.devices.len());
    for device in &approval.devices {
        let hex = device.key.to_hex();
        let proof = device
            .phone_proof
            .as_ref()
            .map(ApprovalPhoneProof::fields)
            .transpose()?;
        let (word, reason) = state.fields();
        tx.execute(
            "INSERT INTO computer_approvals (approval_id, device_key, device_class, ed25519,
                machine_key, machine_id, name, run, account_binding, request, enrollment_id,
                approver_key, approver_name, approver_class, approver_generation, source, replaces,
                received_ms, delay_ms, effective_ms, expires_ms, proof_kind, proof_key,
                person_said_yes, state, reason, ended_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                     ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
            rusqlite::params![
                id,
                hex,
                device.class.as_str(),
                device.ed25519.map(hex::encode),
                device.machine_key.map(hex::encode),
                device.machine_id.as_ref().map(MachineId::as_str),
                device.name,
                hex::encode(approval.run),
                approval.account_binding,
                approval.request,
                device.enrollment_id,
                approval.approver.to_hex(),
                approval.approver_name,
                approval.approver_class.as_str(),
                generation,
                source,
                device.replaces.map(|key| key.to_hex()),
                sql_integer(now)?,
                sql_integer(approval.effective_after_ms)?,
                sql_integer(effective)?,
                sql_integer(expires)?,
                proof.as_ref().map(|(kind, _)| kind),
                proof.as_ref().map(|(_, bytes)| bytes),
                person_said_yes,
                word,
                reason,
                matches!(state, ApprovalState::Refused(_)).then_some(sql_integer(now)?),
            ],
        )?;
        if person_said_yes {
            introduce::clear_mark_tx(tx, &hex)?;
        }
        let mut saved = load(tx, &id, &hex)?.ok_or(rusqlite::Error::InvalidQuery)?;
        if saved.source == ApprovalSource::ExchangeNew {
            // If the device is already listed, remember its current enrollment
            // before a later registry update can replace it.
            if let Err(state @ ApprovalState::Refused(_)) = checked_pins_tx(tx, &saved)? {
                set_state_tx(tx, &saved, state, now)?;
                saved.row.state = state;
            }
        }
        if matches!(approval.source, ApprovalSource::Statement { .. })
            && matches!(saved.row.state, ApprovalState::Waiting(_))
            && effective > now
        {
            keep_statement_notice(tx, &saved, false)?;
        }
        result.push(saved.row);
    }
    Ok((SaveApproval::Stored(result), true))
}

fn keep_statement_notice(
    tx: &rusqlite::Connection,
    saved: &Saved,
    granted: bool,
) -> rusqlite::Result<()> {
    let row = &saved.row;
    let name = paired_devices::computer_display_name(row.device, &row.name);
    let allowed_by = paired_devices::computer_display_name(saved.approver, &row.allowed_by);
    let title = if granted {
        format!("{name} works with this computer now, allowed on {allowed_by}.")
    } else {
        format!("{name} was added from another network by {allowed_by}. It starts to work here in ten minutes.")
    };
    let id = hex::encode(row.id);
    let key = format!("computer-approval:{id}:{}", row.device.fingerprint());
    let mut notice = serde_json::json!({"severity": "attention", "key": key,
        "client_id": format!("{key}:{}", if granted { "granted" } else { "waiting" })});
    if title.chars().count() > 120 {
        let short: String = title.chars().take(119).collect();
        notice["title"] = serde_json::json!(format!("{}…", short.trim_end()));
        notice["body"] = serde_json::json!(title);
    } else {
        notice["title"] = serde_json::json!(title);
    }
    super::waiting_notices::keep_notice_tx(tx, &notice)?;
    Ok(())
}

fn load(conn: &rusqlite::Connection, id: &str, hex: &str) -> rusqlite::Result<Option<Saved>> {
    conn.query_row(
        "SELECT * FROM computer_approvals WHERE approval_id = ?1 AND device_key = ?2",
        [id, hex],
        saved_row,
    )
    .optional()
}

fn set_state_tx(
    tx: &rusqlite::Transaction<'_>,
    row: &Saved,
    state: ApprovalState,
    now: u64,
) -> rusqlite::Result<bool> {
    if state == row.row.state {
        return Ok(false);
    }
    let (state, reason) = state.fields();
    tx.execute(
        "UPDATE computer_approvals SET state = ?3, reason = ?4, ended_ms = ?5
         WHERE approval_id = ?1 AND device_key = ?2 AND state = 'waiting'",
        rusqlite::params![
            hex::encode(row.row.id),
            row.device.key.to_hex(),
            state,
            reason,
            (state != "waiting").then_some(sql_integer(now)?)
        ],
    )
    .map(|n| n != 0)
}

/// The enrollment of this computer for which the account refused an app of its own.
const COMPANION_REFUSED: &str = "companion_refused";

fn companion_acceptance_conn(
    tx: &rusqlite::Transaction<'_>,
    enrollment_id: &str,
) -> rusqlite::Result<Option<bool>> {
    tx.query_row(
        "SELECT MAX(a.accepted_ms IS NOT NULL) FROM computer_approvals a
         JOIN qr_account_snapshot s ON s.id = 1 AND s.binding = a.account_binding
         WHERE a.source = 'exchange_new' AND a.request = ?1 AND a.state <> 'refused'",
        [enrollment_id],
        |row| row.get(0),
    )
}

/// Conditions that are common to an evaluator pass and an introduction using
/// this approval. Record the first sighting even if the person or timer is not
/// ready yet, so a later enrollment cannot inherit the earlier decision.
fn checked_pins_tx(
    tx: &rusqlite::Transaction<'_>,
    saved: &Saved,
) -> rusqlite::Result<Result<Pins, ApprovalState>> {
    use ApprovalReason::{Account, Changed};
    use ApprovalState::{Refused, Waiting};
    let device = &saved.device;
    let hex = device.key.to_hex();
    if !pairing::bound(tx)? {
        return Ok(Err(Waiting(Account)));
    }
    if pairing::selected_binding(tx)?.as_ref() != Some(&saved.account_binding) {
        return Ok(Err(if saved.own_enrollment_id.is_some() {
            Waiting(Account)
        } else {
            Refused(Changed)
        }));
    }
    if let Some(state) = own_enrollment_state(tx, saved)? {
        return Ok(Err(state));
    }
    let pins = match device.class {
        ApprovalDeviceClass::Computer => {
            let Some(found) = introduce::account_computer(tx, device.key)? else {
                return Ok(Err(Waiting(Account)));
            };
            found.pins
        }
        ApprovalDeviceClass::Phone => {
            let Some(found) = remote_pair::registered_device(tx, device.key)?
                .filter(|found| found.class == Some(fed_core::remote_pair::Class::Phone))
            else {
                return Ok(Err(Waiting(Account)));
            };
            introduce::account_pins(tx, &hex, Some(found.enrollment_id))?
        }
    };
    let ed25519: Option<String> = tx
        .query_row(
            "SELECT ed25519_pubkey_hex FROM rdv_registry_approval_keys
         WHERE peer_pubkey_hex = ?1 AND binding = ?2",
            rusqlite::params![hex, saved.account_binding],
            |r| r.get(0),
        )
        .optional()?;
    let Some(ed25519) = ed25519 else {
        return Ok(Err(Waiting(Account)));
    };
    // Ids of enrollments sort by time: the list still shows the one before this approval.
    if matches!((&device.enrollment_id, &pins.enrollment_id), (Some(expected), Some(listed)) if listed < expected)
    {
        return Ok(Err(Waiting(Account)));
    }
    if device
        .ed25519
        .is_some_and(|expected| hex::encode(expected) != ed25519)
        || matches!((&device.enrollment_id, &pins.enrollment_id), (Some(expected), Some(listed)) if expected != listed)
        || saved
            .pins
            .as_ref()
            .is_some_and(|(key, pinned)| *key != ed25519 || *pinned != pins)
    {
        return Ok(Err(Refused(Changed)));
    }
    if device.enrollment_id.is_some() && pins.enrollment_id.is_none() {
        return Ok(Err(Waiting(Account)));
    }
    if saved.pins.is_none() {
        tx.execute(
            "UPDATE computer_approvals SET pinned_ed25519 = ?3, pinned_enrollment_id = ?4,
                pinned_lineage = ?5, pinned_roster_version = ?6
             WHERE approval_id = ?1 AND device_key = ?2 AND state = 'waiting'",
            rusqlite::params![
                hex::encode(saved.row.id),
                hex,
                ed25519,
                pins.enrollment_id,
                pins.lineage,
                sql_integer(pins.roster_version)?
            ],
        )?;
    }
    Ok(Ok(pins))
}

fn own_enrollment_state(
    tx: &rusqlite::Transaction<'_>,
    saved: &Saved,
) -> rusqlite::Result<Option<ApprovalState>> {
    let Some(expected) = &saved.own_enrollment_id else {
        return Ok(None);
    };
    let waiting = ApprovalState::Waiting(ApprovalReason::Account);
    let own: Option<String> = tx
        .query_row(
            "SELECT public_key_hex FROM fed_identity WHERE id = 0",
            [],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    let Some(own) = own else {
        return Ok(Some(waiting));
    };
    let own = PublicKey::from_hex(&own).map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(match pairing::own_enrollment_on_bound_list(tx, own)? {
        Some(enrollment_id) if enrollment_id == *expected => None,
        // The saved list is from before this computer joined again; the new one is on its way.
        Some(enrollment_id) if enrollment_id < *expected => Some(waiting),
        Some(_) => Some(ApprovalState::Refused(ApprovalReason::Changed)),
        None => Some(waiting),
    })
}

enum Decision {
    State(ApprovalState),
    Grant {
        pins: Pins,
        replace: Option<PublicKey>,
    },
}

#[allow(clippy::too_many_arguments)]
fn decide_tx<H>(
    tx: &rusqlite::Transaction<'_>,
    saved: &Saved,
    now: u64,
    phone_allowed: &impl Fn() -> Option<bool>,
    lock_idle: &impl Fn(PublicKey) -> Option<H>,
    guard: &mut Option<H>,
    journal_readable: bool,
    awaits_list: bool,
) -> rusqlite::Result<Decision> {
    use introduce::MachineIdHolder;
    use ApprovalReason::*;
    use ApprovalState::{Granted, Refused, Waiting};
    let key = saved.device.key;
    let hex = key.to_hex();
    let state = |state| Ok(Decision::State(state));
    if saved.row.expires_ms <= now {
        return state(Refused(Expired));
    }
    // The new computer saves this before it joins. Until then it can still have the device
    // list of an account that it was in before.
    if saved.own_enrollment_id.is_some()
        && (!pairing::bound(tx)?
            || pairing::selected_binding(tx)?.as_ref() != Some(&saved.account_binding))
    {
        return state(Waiting(Account));
    }
    if let Some(own_state) = own_enrollment_state(tx, saved)? {
        return state(own_state);
    }
    if let ApprovalSource::Statement {
        approver_generation,
    } = saved.source
    {
        if !phone_can_approve(tx, saved.approver, approver_generation, phone_allowed)? {
            return state(Refused(Ended));
        }
    }
    // A pairing that is saved here can be over: the device can have left the account and come
    // back while this computer was off. Only the account's list tells.
    if awaits_list && saved.pins.is_none() && pairing::bound(tx)? {
        return state(Waiting(Account));
    }
    let class = saved.device.class;
    let entry = roster::roster_entry_conn(tx, &hex)?;
    let ended = match class {
        ApprovalDeviceClass::Computer => {
            cpair::computer_pairing_ended_by_rejoin(tx, &hex, entry.as_ref())?
        }
        ApprovalDeviceClass::Phone => cpair::device_pairing_ended_by_rejoin(tx, key)?,
    };
    if remote_pair::verified_generation(tx, key, class.as_str())?.is_some()
        && !ended
        && !introduce::held_after_restore(tx, &hex)?
    {
        // An existing pairing doesn't need another grant, but an unconfirmed
        // exchange should still not report that its devices have been added.
        return state(
            if saved.source == ApprovalSource::ExchangeNew && !saved.accepted {
                Waiting(Accept)
            } else if now < saved.row.effective_ms {
                Waiting(Time)
            } else {
                Granted
            },
        );
    }
    if rdv_is_tombstoned_conn(tx, &hex)? {
        // A computer that left the account and is added again still counts as removed until
        // the account lists it again. This approval is for the new enrollment, so it waits.
        let ended = saved.pins.is_some()
            || super::rendezvous::rdv_removal_covers_enrollment_conn(
                tx,
                &hex,
                saved.device.enrollment_id.as_deref(),
            )?;
        return state(if ended {
            Refused(Removed)
        } else {
            Waiting(Account)
        });
    }
    let pins = match checked_pins_tx(tx, saved)? {
        Ok(pins) => pins,
        Err(wait) => return state(wait),
    };
    let held = introduce::held_after_restore(tx, &hex)?;
    if let Some(entry) = entry {
        let expected = match class {
            ApprovalDeviceClass::Computer => DeviceClass::Computer,
            ApprovalDeviceClass::Phone => DeviceClass::Phone,
        };
        let same_class = entry.device_class.is_none_or(|class| class == expected);
        if !same_class
            || !(entry.provenance == Provenance::Local(LocalTrust::Pending)
                || (entry.provenance == Provenance::Local(LocalTrust::Verified)
                    && (entry.gone_from_account || ended || held)))
        {
            return state(Refused(Removed));
        }
    }
    let replace = if let Some(id) = &saved.device.machine_id {
        match introduce::machine_id_holder_state(tx, key, id.as_str())? {
            MachineIdHolder::Nobody => None,
            MachineIdHolder::Taken(Some(old))
                if Some(old) == saved.device.replaces
                    && !introduce::held_after_restore(tx, &old.to_hex())?
                    && matches!(cpair::replacement_holder(tx, key, id)?, Some(CpairMachineHolder::Eligible(found, _)) if found == old) =>
            {
                Some(old)
            }
            MachineIdHolder::Dead(old) if Some(old) == saved.device.replaces => Some(old),
            _ => return state(Refused(MachineAlreadyPaired)),
        }
    } else {
        None
    };
    if let Some(old) = replace {
        *guard = lock_idle(old);
        if guard.is_none() {
            return state(Refused(MachineAlreadyPaired));
        }
    }
    if !saved.person_said_yes
        && (!journal_readable
            || introduce::marked_conn(tx, &hex)?
            || held
            || hold_needs_journal(tx)?)
    {
        return state(Waiting(Person));
    }
    if saved.source == ApprovalSource::ExchangeNew && !saved.accepted {
        return state(Waiting(Accept));
    }
    if now < saved.row.effective_ms {
        return state(Waiting(Time));
    }
    Ok(Decision::Grant { pins, replace })
}

pub(super) enum IntroductionApproval {
    None,
    Waiting,
    Ready,
}

pub(super) fn introduction_approval_tx(
    tx: &rusqlite::Transaction<'_>,
    device: PublicKey,
    machine_id: &str,
    has_old_holder: bool,
) -> rusqlite::Result<IntroductionApproval> {
    let rows = tx
        .prepare_cached(
            "SELECT * FROM computer_approvals WHERE device_key = ?1 AND device_class = 'computer'
         AND source IN ('exchange_new', 'exchange_approver') AND state IN ('waiting', 'granted')",
        )?
        .query_map([device.to_hex()], saved_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut waiting = false;
    for saved in rows {
        let now = now_unix_ms();
        if now >= saved.row.expires_ms {
            continue;
        }
        // Only the evaluator can use an approval to retire another pairing:
        // it checks the exact key and keeps its session guard through commit.
        if has_old_holder
            || saved.source == ApprovalSource::ExchangeNew && !saved.accepted
            || now < saved.row.effective_ms
        {
            waiting = true;
            continue;
        }
        if saved.device.machine_id.as_ref().map(MachineId::as_str) == Some(machine_id) {
            match checked_pins_tx(tx, &saved)? {
                Ok(_) => return Ok(IntroductionApproval::Ready),
                Err(ApprovalState::Waiting(_)) if saved.own_enrollment_id.is_some() => {
                    waiting = true
                }
                Err(_) => {}
            }
        }
    }
    Ok(if waiting {
        IntroductionApproval::Waiting
    } else {
        IntroductionApproval::None
    })
}

fn write_grant_tx(
    tx: &rusqlite::Transaction<'_>,
    journal: &mut File,
    data_dir: &Path,
    own: PublicKey,
    saved: &Saved,
    pins: Pins,
    now: u64,
) -> rusqlite::Result<bool> {
    let device = &saved.device;
    if let Some(machine_id) = &device.machine_id {
        let (kind, generation) = match saved.source {
            ApprovalSource::Statement {
                approver_generation,
            } => (introduce::IntroducerKind::Phone, Some(approver_generation)),
            _ => (introduce::IntroducerKind::Approval, None),
        };
        let granted = introduce::write_approved_computer_tx(
            tx,
            journal,
            data_dir,
            introduce::ApprovedComputerGrant {
                own,
                device: device.key,
                name: paired_devices::computer_display_name(device.key, &device.name),
                machine_id: machine_id.clone(),
                pins,
                person_said_yes: saved.person_said_yes,
                one_app_without_hold: Some(true),
                may_introduce: true,
                introducer: saved.approver,
                introducer_pairing_id: generation
                    .map(|generation| pairing_id_for_approval(tx, generation))
                    .transpose()?
                    .unwrap_or_default(),
                introduction_id: saved.row.id,
                kind,
            },
            || Ok(Some(saved.row.allowed_by.clone())),
        )?;
        if granted {
            introduce::received_device_paired_tx(tx, device.key)?;
        }
        Ok(granted)
    } else {
        use super::android_proof::PhoneProof;
        let proof = match device.phone_proof.as_ref() {
            Some(ApprovalPhoneProof::AppAttest(key)) => PhoneProof::AppAttest(key),
            Some(ApprovalPhoneProof::Android(proof)) => PhoneProof::Android(proof),
            None => PhoneProof::Absent,
        };
        Ok(remote_pair::write_approved_remote_device_tx(
            tx,
            journal,
            data_dir,
            remote_pair::ApprovedRemoteDevice {
                device: device.key,
                class: fed_core::remote_pair::Class::Phone,
                lineage: pins.lineage.as_deref(),
                roster_version: pins.roster_version,
                ended: cpair::device_pairing_ended_by_rejoin(tx, device.key)?,
                stored_device: Some((own, &device.name)),
                group: None,
                proof,
                confirmer: own,
                without_hold: true,
                now,
            },
        )?
        .is_some())
    }
}

fn pairing_id_for_approval(
    tx: &rusqlite::Transaction<'_>,
    generation: u64,
) -> rusqlite::Result<String> {
    let incarnation: String = tx.query_row(
        "SELECT incarnation FROM fed_identity WHERE id = 0",
        [],
        |row| row.get(0),
    )?;
    Ok(pairing_id(&incarnation, generation))
}

fn audit_grant_tx(
    tx: &rusqlite::Transaction<'_>,
    saved: &Saved,
    replaced: Option<PublicKey>,
    now: u64,
) -> rusqlite::Result<()> {
    append_audit_rows_tx(tx, &[AuditEvent {
        ts_unix_ms: now,
        peer_fingerprint: saved.device.key.fingerprint(),
        incarnation: String::new(),
        seq: 0,
        module: "callosum".into(),
        tool: "computer_approval".into(),
        decision: "granted".into(),
        outcome: Some("granted".into()),
        duration_ms: None,
        detail: Some(serde_json::json!({"approval_id": hex::encode(saved.row.id),
            "introduced_by": saved.approver.fingerprint(), "replaced": replaced.map(|key| key.fingerprint())}).to_string()),
    }])?;
    Ok(())
}

/// End the approval with which another device added this computer to `account`, because this
/// computer has left that account. While it stands, `join new-start` refuses a new code.
pub(super) fn end_new_computer_join_tx(
    tx: &rusqlite::Connection,
    account: &str,
) -> rusqlite::Result<usize> {
    cancel_approvals_tx(
        tx,
        "source = 'exchange_new' AND json_extract(new_join_material, '$.account') = ?2",
        &[&account],
    )
}

/// `condition` counts its parameters from `?2`.
fn cancel_approvals_tx(
    tx: &rusqlite::Connection,
    condition: &str,
    params: &[&dyn rusqlite::ToSql],
) -> rusqlite::Result<usize> {
    let now = sql_integer(now_unix_ms())?;
    let mut all: Vec<&dyn rusqlite::ToSql> = vec![&now];
    all.extend(params);
    tx.execute(
        &format!("UPDATE computer_approvals
                  SET state = CASE WHEN state = 'waiting' THEN 'refused' ELSE state END,
                      reason = CASE WHEN state = 'waiting' THEN 'cancelled' ELSE reason END,
                      ended_ms = CASE WHEN state = 'waiting' THEN ?1 ELSE ended_ms END,
                      new_join_ended = CASE WHEN source = 'exchange_new' THEN 1 ELSE new_join_ended END
                  WHERE {condition} AND (state = 'waiting' OR
                      (source = 'exchange_new' AND new_join_material IS NOT NULL AND new_join_ended = 0))"),
        all.as_slice(),
    )
}

pub(super) fn cancel_add_request_tx(
    tx: &rusqlite::Transaction<'_>,
    request: &str,
    binding: &str,
    now: u64,
) -> rusqlite::Result<usize> {
    tx.execute(
        "UPDATE computer_approvals SET state = 'refused', reason = 'cancelled', ended_ms = ?3
         WHERE request = ?1 AND account_binding = ?2 AND state = 'waiting'",
        rusqlite::params![request, binding, sql_integer(now)?],
    )
}

impl FedStore {
    /// An eligible pairing, and the key with which its person approves, if registered.
    pub fn computer_approval_statement_key(
        &self,
        phone: PublicKey,
        generation: u64,
    ) -> Result<Option<StatementKey>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let result = statement_key(&tx, phone, generation)?;
            tx.commit()?;
            Ok(result)
        })
    }

    /// Confirm the account and verification key under the write lock. Only an
    /// existing approval may be repeated after the statement's acceptance window.
    pub fn computer_approval_save_statement(
        &self,
        own: PublicKey,
        approval: &ComputerApproval,
        key: &[u8; 65],
        clock: impl Fn() -> u64,
        within_window: impl FnOnce(u64) -> bool,
        phone_allowed: impl Fn() -> Option<bool>,
    ) -> Result<SaveStatement, StoreError> {
        let ApprovalSource::Statement {
            approver_generation,
        } = approval.source
        else {
            return Ok(SaveStatement::Saved(SaveApproval::Invalid));
        };
        let (result, changed) = with_maybe_write_transaction(self, |tx| {
            if super::enrollment::account_binding(tx)?.as_ref() != Some(&approval.account_binding) {
                return Ok((
                    (SaveStatement::Refused(ApprovalReason::Changed), false),
                    false,
                ));
            }
            if statement_key(tx, approval.approver, approver_generation)?
                .and_then(|(_, registered)| registered)
                .as_ref()
                != Some(key)
            {
                return Ok((
                    (SaveStatement::Refused(ApprovalReason::Ended), false),
                    false,
                ));
            }
            let now = clock();
            let known: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM computer_approvals WHERE approval_id = ?1
                    AND (state = 'waiting' OR ended_ms > ?2))",
                rusqlite::params![
                    hex::encode(approval.id),
                    sql_integer(now.saturating_sub(RETAIN_MS))?
                ],
                |row| row.get(0),
            )?;
            if !known && !within_window(now) {
                return Ok((
                    (SaveStatement::Refused(ApprovalReason::Expired), false),
                    false,
                ));
            }
            let (result, changed) = save_rows_tx(tx, approval, own, now, &phone_allowed)?;
            Ok(((SaveStatement::Saved(result), changed), changed))
        })?;
        if changed {
            self.management_signals.introductions_changed();
            self.management_signals.notice_waits();
        }
        Ok(result)
    }

    /// `None` if the current enrollment didn't come from a saved approval by code;
    /// otherwise whether the person here pressed Continue for that exchange.
    pub fn companion_acceptance(&self, own: PublicKey) -> Result<Option<bool>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            match super::pairing::own_enrollment_on_bound_list(&tx, own)? {
                Some(enrollment_id) => companion_acceptance_conn(&tx, &enrollment_id),
                None => Ok(None),
            }
        })
    }

    /// [`Self::companion_acceptance`], but `None` as well once the account has said that
    /// this enrollment can't bring in an app any more.
    pub fn companion_offer(&self, own: PublicKey) -> Result<Option<bool>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let Some(enrollment_id) = super::pairing::own_enrollment_on_bound_list(&tx, own)?
            else {
                return Ok(None);
            };
            let refused = super::enrollment::read_field(&tx, COMPANION_REFUSED)?;
            if refused.as_ref().and_then(|id| id.as_str()) == Some(enrollment_id.as_str()) {
                return Ok(None);
            }
            companion_acceptance_conn(&tx, &enrollment_id)
        })
    }

    /// The account allows one app for each computer, once, and has refused another.
    pub fn companion_refused(&self, own: PublicKey) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            if let Some(enrollment_id) = super::pairing::own_enrollment_on_bound_list(tx, own)? {
                super::enrollment::write_fields(tx, &[(COMPANION_REFUSED, enrollment_id.into())])?;
            }
            Ok(())
        })
    }

    /// Save a verified approval as one decision. Repeats cannot reset its clock,
    /// clear a mark, or revive a row that has ended.
    pub fn computer_approval_save(
        &self,
        own: PublicKey,
        approval: &ComputerApproval,
        clock: impl Fn() -> u64,
        phone_allowed: impl Fn() -> Option<bool>,
    ) -> Result<SaveApproval, StoreError> {
        let (result, changed) = with_maybe_write_transaction(self, |tx| {
            let (result, changed) = save_rows_tx(tx, approval, own, clock(), &phone_allowed)?;
            Ok(((result, changed), changed))
        })?;
        if changed {
            self.management_signals.introductions_changed();
        }
        Ok(result)
    }

    /// The person at the new computer has pressed Continue. This does not
    /// shorten the waiting period or change the device list they accepted.
    pub fn computer_approval_accept(
        &self,
        id: [u8; 16],
        clock: impl Fn() -> u64,
    ) -> Result<ApprovalAcceptance, StoreError> {
        let id = hex::encode(id);
        let (result, changed) = with_maybe_write_transaction(self, |tx| {
            let now = sql_integer(clock())?;
            let mut rows = tx
                .prepare_cached(
                    "SELECT device_key, accepted_ms, state = 'waiting' FROM computer_approvals
                 WHERE approval_id = ?1 AND source = 'exchange_new' AND expires_ms > ?2
                 AND new_join_ended = 0 AND (state = 'waiting' OR new_join_material IS NOT NULL)",
                )?
                .query_map(rusqlite::params![id, now], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if rows.is_empty() {
                return Ok(((ApprovalAcceptance::Over, false), false));
            }
            rows.retain(|(_, accepted, _)| accepted.is_none());
            for (hex, _, waiting) in &rows {
                if *waiting {
                    introduce::clear_mark_tx(tx, hex)?;
                }
                tx.execute(
                    "UPDATE computer_approvals SET accepted_ms = ?3, person_said_yes = 1
                     WHERE approval_id = ?1 AND device_key = ?2",
                    rusqlite::params![id, hex, now],
                )?;
            }
            let changed = !rows.is_empty();
            let result = if changed {
                ApprovalAcceptance::Accepted
            } else {
                ApprovalAcceptance::AlreadyAccepted
            };
            Ok(((result, changed), changed))
        })?;
        if changed {
            self.management_signals.introductions_changed();
        }
        Ok(result)
    }

    pub fn computer_approval_cancel(&self, id: [u8; 16]) -> Result<usize, StoreError> {
        self.cancel_approvals("approval_id = ?2", &hex::encode(id))
    }

    /// Cancel only rows for this request, not others for the same enrollment.
    /// The account service only cancels before the computer joins. A statement that
    /// arrives later cannot grant: the signed device list will never contain
    /// that enrollment. A computer already in the account cannot use this cancellation.
    pub fn computer_approvals_cancel_request(
        &self,
        account_binding: &str,
        request: &str,
        clock: impl Fn() -> u64,
    ) -> Result<usize, StoreError> {
        if !ulid(request) {
            return Err(StoreError::Backend(
                "invalid computer addition request id".into(),
            ));
        }
        let changed = with_maybe_write_transaction(self, |tx| {
            if super::enrollment::account_binding(tx)?.as_deref() != Some(account_binding) {
                return Ok((0, false));
            }
            let changed = cancel_add_request_tx(tx, request, account_binding, clock())?;
            Ok((changed, changed != 0))
        })?;
        if changed != 0 {
            self.management_signals.introductions_changed();
        }
        Ok(changed)
    }

    pub fn new_computer_join_end(&self, request: &str) -> Result<usize, StoreError> {
        self.cancel_approvals("request = ?2 AND source = 'exchange_new'", request)
    }

    fn cancel_approvals(&self, condition: &str, id: &str) -> Result<usize, StoreError> {
        let changed = with_maybe_write_transaction(self, |tx| {
            let changed = cancel_approvals_tx(tx, condition, &[&id])?;
            Ok((changed, changed != 0))
        })?;
        if changed != 0 {
            self.management_signals.introductions_changed();
        }
        Ok(changed)
    }

    pub fn computer_approval_answer(
        &self,
        id: [u8; 16],
        device: PublicKey,
        yes: bool,
        clock: impl Fn() -> u64,
    ) -> Result<bool, StoreError> {
        let id = hex::encode(id);
        let hex = device.to_hex();
        let changed = with_maybe_write_transaction(self, |tx| {
            let Some(saved) = load(tx, &id, &hex)? else {
                return Ok((false, false));
            };
            let now = clock();
            if saved.row.state != ApprovalState::Waiting(ApprovalReason::Person)
                || now >= saved.row.expires_ms
                || saved.person_said_yes
            {
                return Ok((false, false));
            }
            if yes {
                introduce::clear_mark_tx(tx, &hex)?;
                tx.execute(
                    "UPDATE computer_approvals SET person_said_yes = 1
                     WHERE approval_id = ?1 AND device_key = ?2",
                    rusqlite::params![id, hex],
                )?;
            } else {
                if saved.device.class == ApprovalDeviceClass::Computer {
                    introduce::mark_tx(tx, &hex, now)?;
                }
                set_state_tx(
                    tx,
                    &saved,
                    ApprovalState::Refused(ApprovalReason::Declined),
                    now,
                )?;
            }
            Ok((true, true))
        })?;
        if changed {
            self.management_signals.introductions_changed();
        }
        Ok(changed)
    }

    pub fn computer_approval_question(
        &self,
        id: [u8; 16],
        device: PublicKey,
        now: u64,
    ) -> Result<Option<introduce::IntroductionQuestion>, StoreError> {
        self.store.with_conn(|conn| {
            let Some(saved) = load(conn, &hex::encode(id), &device.to_hex())? else {
                return Ok(None);
            };
            Ok(
                (saved.row.state == ApprovalState::Waiting(ApprovalReason::Person)
                    && !saved.person_said_yes
                    && now < saved.row.expires_ms)
                    .then_some(introduce::IntroductionQuestion {
                        device,
                        device_name: saved.row.name,
                        introducer: saved.approver,
                        introducer_name: saved.row.allowed_by,
                    }),
            )
        })
    }

    pub fn computer_approval_state(
        &self,
        id: [u8; 16],
    ) -> Result<Vec<ComputerApprovalRow>, StoreError> {
        self.store.with_conn(|conn| {
            conn.prepare_cached(
                "SELECT * FROM computer_approvals WHERE approval_id = ?1 ORDER BY device_key",
            )?
            .query_map([hex::encode(id)], display_row)?
            .collect()
        })
    }

    pub fn computer_approval_has_request(
        &self,
        binding: &str,
        request: &str,
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM computer_approvals WHERE account_binding = ?1 AND request = ?2)",
            [binding, request], |row| row.get(0),
        ))
    }

    pub fn computer_approvals_waiting(&self) -> Result<Vec<ComputerApprovalRow>, StoreError> {
        self.store.with_conn(|conn| conn.prepare_cached(
            "SELECT * FROM computer_approvals WHERE state = 'waiting' ORDER BY effective_ms, approval_id, device_key",
        )?.query_map([], display_row)?.collect())
    }

    pub fn computer_approvals_next_effective_ms(
        &self,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        self.store.with_conn(|conn| conn.query_row(
            "SELECT MIN(effective_ms) FROM computer_approvals WHERE state = 'waiting' AND effective_ms > ?1",
            [sql_integer(now)?], |r| match r.get::<_, Option<i64>>(0)? {
                Some(_) => sql_unsigned(r, 0).map(Some),
                None => Ok(None),
            },
        ))
    }

    /// Decide each waiting row on its own transaction so an error in one row
    /// leaves it waiting without stopping the others. Read the clock after
    /// locking, not when the caller schedules this pass.
    pub fn computer_approvals_evaluate<H>(
        &self,
        own: PublicKey,
        clock: impl Fn() -> u64,
        phone_allowed: impl Fn() -> Option<bool>,
        lock_idle: impl Fn(PublicKey) -> Option<H>,
        withdraw: impl Fn(PublicKey),
        granted: impl Fn(PublicKey),
    ) -> Result<(), StoreError> {
        let rows = self.computer_approvals_waiting()?;
        let mut first_error = None;
        for row in rows {
            let result = self.evaluate_approval_row(
                own,
                &row,
                &clock,
                &phone_allowed,
                &lock_idle,
                &withdraw,
            );
            match result {
                Ok(true) => granted(row.device),
                Ok(false) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        with_maybe_write_transaction(self, |tx| Ok(((), sweep_tx(tx, clock())?)))?;
        first_error.map_or(Ok(()), Err)
    }

    /// Whether this made a new pairing.
    fn evaluate_approval_row<H>(
        &self,
        own: PublicKey,
        row: &ComputerApprovalRow,
        clock: &impl Fn() -> u64,
        phone_allowed: &impl Fn() -> Option<bool>,
        lock_idle: &impl Fn(PublicKey) -> Option<H>,
        withdraw: &impl Fn(PublicKey),
    ) -> Result<bool, StoreError> {
        let _vault = self
            .remote_vault_fence
            .lock()
            .map_err(|_| StoreError::Backend("remote pairing vault fence unavailable".into()))?;
        let mut journal = lock_roster_retirement_journal(self.data_dir())?;
        let journal_readable =
            read_locked_roster_retirement_journal(&mut journal, self.data_dir()).is_ok();
        let mut retirement = RetirementJournal::new(&mut journal);
        let mut guard = None;
        let mut replaced = None;
        let mut renamed = false;
        let hex = row.device.to_hex();
        let id = hex::encode(row.id);
        let result = with_maybe_hello_pairing_transaction(self, |tx| {
            let Some(saved) = load(tx, &id, &hex)? else {
                return Ok((false, false));
            };
            if !matches!(saved.row.state, ApprovalState::Waiting(_)) {
                return Ok((false, false));
            }
            let now = clock();
            let changes = tx.total_changes();
            let (mut state, mut granted) = (ApprovalState::Granted, false);
            match decide_tx(
                tx,
                &saved,
                now,
                phone_allowed,
                lock_idle,
                &mut guard,
                journal_readable,
                self.management_signals.account_online.awaits_list(),
            )? {
                Decision::State(next) => state = next,
                Decision::Grant { pins, replace } => {
                    // The clock may have moved while reading the list or taking
                    // the session guard. Never turn a timer wake into permission.
                    let now = clock();
                    if now >= saved.row.expires_ms {
                        state = ApprovalState::Refused(ApprovalReason::Expired);
                    } else if now < saved.row.effective_ms {
                        state = ApprovalState::Waiting(ApprovalReason::Time);
                    } else {
                        if let Some(old) = replace {
                            replaced = Some(old);
                            renamed = cpair::retire_replaced_computer_tx(
                                tx,
                                &mut retirement,
                                self.data_dir(),
                                old,
                            )?;
                        }
                        granted = write_grant_tx(
                            tx,
                            retirement.file_mut(),
                            self.data_dir(),
                            own,
                            &saved,
                            pins,
                            now,
                        )?;
                        if granted {
                            audit_grant_tx(tx, &saved, replace, now)?;
                            if matches!(saved.source, ApprovalSource::Statement { .. }) {
                                keep_statement_notice(tx, &saved, true)?;
                            }
                            // A replacement may have waited for a journal fsync.
                            // Check again before committing either trust change.
                            let before_commit = clock();
                            if before_commit < saved.row.effective_ms
                                || before_commit >= saved.row.expires_ms
                            {
                                return Ok((false, false));
                            }
                        } else if replace.is_some() {
                            // Never commit the retirement without the new grant.
                            return Err(rusqlite::Error::InvalidQuery);
                        } else {
                            state = ApprovalState::Refused(ApprovalReason::Changed);
                        }
                    }
                }
            }
            set_state_tx(tx, &saved, state, now)?;
            Ok((granted, tx.total_changes() != changes))
        });
        if matches!(result, Ok(true)) {
            if let Some(old) = replaced {
                withdraw(old);
            }
        }
        drop(guard);
        let started = retirement.into_started();
        if !matches!(result, Ok(true)) {
            if let Some((old, line)) = replaced.zip(started) {
                cpair::repair_uncommitted_replacement(self, &mut journal, old, line)?;
            }
        }
        match result {
            Ok(false) => Ok(false),
            Ok(true) => {
                if renamed {
                    self.name_only_this_instance();
                }
                self.first_apps.paired(row.device, None);
                self.management_signals.introductions_changed();
                self.management_signals.pairing_changed();
                self.management_signals.join_ack_outbox_changed();
                self.management_signals.notice_waits();
                self.management_signals.notify_device_configuration();
                // This only compacts evidence for a grant that has committed.
                let _ = pairing_roster_repair(&mut journal, self.data_dir(), &hex, clock());
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
#[path = "computer_approvals_tests.rs"]
mod tests;
