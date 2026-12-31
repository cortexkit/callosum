use super::*;

const MAX_RENDEZVOUS_SEQ: u64 = (1 << 53) - 1;
const CLOSE_REVOKED: &str = "close 4001 (revoked)";
const UPGRADE_UNAUTHORIZED: &str = "HTTP 401 on the control upgrade";

/// Whether the service refused the bearer itself. A removed device and a
/// replaced token are refused alike, so this is a reason to ask, not a proof.
pub(super) fn bearer_refused(error: &ControlError) -> bool {
    matches!(
        error,
        ControlError::ServerRefused(CLOSE_REVOKED | UPGRADE_UNAUTHORIZED)
    )
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceTokenClaims {
    pub account_id: String,
    pub x25519_pubkey_hex: String,
    pub token_id: String,
    pub token_version: String,
    pub expires_at_ms: DecimalString,
}

/// Whether a data frame is the service's WebSocket-layer `pong`, sent either
/// as the bare text `pong` or as a JSON object of type `pong`.
pub fn is_unsequenced_pong(bytes: &[u8]) -> bool {
    if bytes.trim_ascii() == b"pong" {
        return true;
    }
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .is_some_and(|value| value.get("type").and_then(Value::as_str) == Some("pong"))
}
pub struct ParsedSignedPayload {
    pub payload: SignedPayload,
    pub dropped_registry_rows: Vec<RegistryRow>,
}

pub fn parse_control_signed_payload(value: Value) -> Result<ParsedSignedPayload, MessageError> {
    parse_signed_payload_value_tolerating_oversized_snapshot_rows(value).map(
        |(payload, dropped_registry_rows)| ParsedSignedPayload {
            payload,
            dropped_registry_rows,
        },
    )
}

pub struct AuthenticatedSignedPayload {
    pub payload: SignedPayload,
    pub dropped_registry_rows: Vec<RegistryRow>,
    pub is_snapshot: bool,
    pub removal_self: Option<bool>,
}

pub fn authenticate_signed_payload<P>(
    pin: &AccountSigningKeyPin,
    state: &mut SessionState,
    mut raw: RawSignedEnvelope,
    bytes: &[u8],
    accepts_tombstone_self: bool,
    parse_payload: P,
) -> Result<Option<AuthenticatedSignedPayload>, ControlError>
where
    P: FnOnce(Value) -> Result<ParsedSignedPayload, MessageError>,
{
    // Authentication must precede cursor mutation and typed payload parsing.
    verify_signed_payload(pin, &raw.key_id, &raw.payload, &raw.sig_hex)?;
    let computer_added = raw.payload["type"] == "computer_added";
    let server_seq = match signed_server_seq(&raw.payload) {
        Ok(seq) => seq,
        Err(_) if computer_added => return Ok(None),
        Err(error) => return Err(error),
    };
    let is_snapshot = raw.payload.get("type").and_then(Value::as_str) == Some("registry_snapshot");
    match state.observe_server_frame(server_seq, is_snapshot, bytes) {
        CursorAction::Process => {}
        CursorAction::Drop => return Ok(None),
        CursorAction::Close => return Err(ControlError::SequenceViolation),
    }
    if is_device_joined_without_event_id(&raw.payload) {
        // Backlog replay sends stored payloads verbatim, and rows stored
        // before join_event_id existed lack it. Refusing the frame would close
        // the session, and the reconnect would replay the same row and close
        // again, forever. Without an id the notice can be neither stored nor
        // acknowledged, so this one frame is dropped; its sequence slot is
        // consumed, so the frames after it are processed normally.
        warn_device_joined_without_event_id(&raw.payload);
        return Ok(None);
    }
    let notice = UnreadableNotice::possible(&raw.payload);
    // The strict envelope parser has already rejected duplicate keys, and
    // the signature above covered `self`. Remove only this negotiated field
    // before applying the existing strict tombstone schema to the rest.
    let removal_self = if accepts_tombstone_self && raw.payload["type"] == "tombstone" {
        match raw
            .payload
            .as_object_mut()
            .and_then(|object| object.remove("self"))
        {
            None => None,
            Some(Value::Bool(value)) => Some(value),
            Some(_) => {
                return Err(ControlError::SignedPayloadParse(MessageError::Validation(
                    "tombstone self must be a boolean".into(),
                )))
            }
        }
    } else {
        None
    };
    match (parse_payload(raw.payload), notice) {
        (
            Ok(ParsedSignedPayload {
                payload,
                dropped_registry_rows,
            }),
            _,
        ) => Ok(Some(AuthenticatedSignedPayload {
            payload,
            dropped_registry_rows,
            is_snapshot,
            removal_self,
        })),
        // Like the join notice above: without a receipt the service sends the
        // notice again on every new session, so ending this one would keep the
        // device off the account until its program is updated.
        (Err(_), _) if computer_added => Ok(None),
        (Err(error), Some(notice)) => {
            notice.warn(&error);
            Ok(None)
        }
        (Err(error), None) => Err(ControlError::SignedPayloadParse(error)),
    }
}

/// A notice that only tells the person something (rdv-wire §5.7 and §5.8). It
/// decides nothing about access, so one that can't be read may be left out.
/// Every other payload changes what this device admits, and a device that can't
/// read one must not go on as if it hadn't arrived.
struct UnreadableNotice {
    kind: &'static str,
    id: String,
}

impl UnreadableNotice {
    /// The notice that `payload` is, if it is one.
    fn possible(payload: &Value) -> Option<Self> {
        let kind = match payload.get("type").and_then(Value::as_str)? {
            "device_approval_pending" => "device_approval_pending",
            "device_approval_resolved" => "device_approval_resolved",
            "device_removal_pending" => "device_removal_pending",
            "device_removal_resolved" => "device_removal_resolved",
            "device_merge_pending" => "device_merge_pending",
            "device_merge_resolved" => "device_merge_resolved",
            "account_deletion_pending" => "account_deletion_pending",
            "account_deletion_resolved" => "account_deletion_resolved",
            _ => return None,
        };
        let id = payload.get("notice_id").and_then(Value::as_str);
        Some(Self {
            kind,
            id: id.unwrap_or("<missing>").to_owned(),
        })
    }

    fn warn(&self, error: &MessageError) {
        if first_warning(&format!("{} {}", self.kind, self.id)) {
            tracing::warn!(target: "rdv-control", kind = self.kind, notice_id = %self.id, %error, "dropping a notice from the account service that this version can't read");
        }
    }
}

fn is_device_joined_without_event_id(payload: &Value) -> bool {
    payload.get("type").and_then(Value::as_str) == Some("device_joined")
        && payload
            .get("join_event_id")
            .and_then(Value::as_str)
            .is_none()
}

/// Dropped notices already warned about, by device or by notice id, so one that
/// is replayed on every reconnect logs once for the life of the process.
/// Bounded because the key comes from the frame; past the bound the warning is
/// no longer logged.
static WARNED_NOTICES: LazyLock<std::sync::Mutex<HashSet<String>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));
const WARNED_NOTICES_LIMIT: usize = 1024;

fn first_warning(key: &str) -> bool {
    WARNED_NOTICES
        .lock()
        .is_ok_and(|mut warned| warned.len() < WARNED_NOTICES_LIMIT && warned.insert(key.into()))
}

fn warn_device_joined_without_event_id(payload: &Value) {
    let device = payload.get("device");
    let field = |name: &str| {
        device
            .and_then(|device| device.get(name))
            .and_then(Value::as_str)
            .unwrap_or("<missing>")
            .to_string()
    };
    let pubkey = field("x25519_pubkey_hex");
    if first_warning(&pubkey) {
        tracing::warn!(target: "rdv-control", name = %field("name"), pubkey = %pubkey, "dropping device_joined without join_event_id: it cannot be stored or acknowledged");
    }
}

pub fn log_dropped_registry_rows(rows: &[RegistryRow], local_pubkey: PublicKey) {
    for row in rows {
        tracing::warn!(target: "rdv-control", name = %row.name, pubkey = %row.x25519_pubkey_hex, "dropped registry row because its candidate list exceeds protocol limits");
        if row.x25519_pubkey_hex == local_pubkey.to_hex() {
            tracing::warn!(target: "rdv-control", name = %row.name, pubkey = %row.x25519_pubkey_hex, "dropped our own registry row because the rendezvous holds more candidates than this device published");
        }
    }
}
/// Parses a decimal sequence number, naming `field` in the error so a bad
/// value is reported against the field that carried it.
pub fn decimal_u64(field: &str, value: &str) -> Result<u64, ControlError> {
    let parsed = value.parse::<u64>().map_err(|e| {
        ControlError::Protocol(format!("invalid rendezvous {field} '{value}': {e}"))
    })?;
    if parsed > MAX_RENDEZVOUS_SEQ {
        return Err(ControlError::Protocol(format!(
            "invalid rendezvous {field} '{value}': above 2^53 - 1"
        )));
    }
    Ok(parsed)
}

pub fn signed_server_seq(payload: &Value) -> Result<Option<u64>, ControlError> {
    payload
        .get("server_seq")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| ControlError::Protocol("signed server_seq is not a string".into()))
                .and_then(|value| decimal_u64("signed server_seq", value))
        })
        .transpose()
}
pub async fn write_control_message<W>(ws: &mut W, message: Message) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    tokio::time::timeout(CONTROL_WRITE_TIMEOUT, ws.send(message))
        .await
        .map_err(|_| ControlError::ControlWriteTimeout)?
        .map_err(|e| ControlError::Protocol(format!("websocket write: {e}")))
}
pub fn verify_signed_payload(
    pin: &AccountSigningKeyPin,
    key_id: &str,
    payload: &serde_json::Value,
    sig_hex: &str,
) -> Result<(), ControlError> {
    verify_payload_signature(pin, key_id, payload, sig_hex).map_err(|e| match e {
        EnvelopeVerificationError::AccountKeyMismatch { .. } => ControlError::AccountKeyMismatch,
        other => ControlError::BadSignature(other.to_string()),
    })
}

pub async fn send_client_message<W>(ws: &mut W, message: &ClientMessage) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let text = if let ClientMessage::AccountDeletionAck(_) = message {
        // This receipt is unsigned. Use its recorded field order rather than
        // the sorted canonical form used for signatures.
        serde_json::to_string(message)
            .map_err(|error| ControlError::Message(MessageError::Serde(error.to_string())))?
    } else {
        canonical_json(message).map_err(ControlError::Message)?
    };
    write_control_message(ws, Message::Text(text.into())).await
}

pub fn message_bytes(message: Message) -> Result<Vec<u8>, ControlError> {
    match message {
        Message::Text(text) => Ok(text.to_string().into_bytes()),
        Message::Binary(bytes) => Ok(bytes.to_vec()),
        Message::Ping(_) | Message::Pong(_) => Ok(Vec::new()),
        Message::Close(Some(frame))
            if frame.code == CloseCode::from(4003) && frame.reason == "device_token_expired" =>
        {
            Err(ControlError::CredentialExpired)
        }
        Message::Close(Some(frame)) if frame.code == CloseCode::from(4001) => {
            Err(ControlError::ServerRefused(CLOSE_REVOKED))
        }
        Message::Close(Some(frame)) if frame.code == CloseCode::from(4003) => Err(
            ControlError::ServerRefused("close 4003 (authentication refused)"),
        ),
        Message::Close(Some(frame)) => match TerminalReason::from_close_code(frame.code.into()) {
            Some(reason) => Err(ControlError::Terminal(reason)),
            None => Err(ControlError::Protocol("websocket closed".to_string())),
        },
        Message::Close(_) => Err(ControlError::Protocol("websocket closed".to_string())),
        Message::Frame(_) => Ok(Vec::new()),
    }
}

pub fn control_connect_error(error: tokio_tungstenite::tungstenite::Error) -> ControlError {
    if let tokio_tungstenite::tungstenite::Error::Http(response) = &error {
        let status = response.status().as_u16();
        if response
            .body()
            .as_ref()
            .is_some_and(|body| crate::account_deletion::account_deleted(status, body))
        {
            return ControlError::Terminal(TerminalReason::AccountDeleted);
        }
        if status == 401
            && response.body().as_ref().is_some_and(|body| {
                serde_json::from_slice::<Value>(body)
                    .ok()
                    .is_some_and(|body| body["error"] == "device_token_expired")
            })
        {
            return ControlError::CredentialExpired;
        }
        match status {
            401 => return ControlError::ServerRefused(UPGRADE_UNAUTHORIZED),
            403 => return ControlError::ServerRefused("HTTP 403 on the control upgrade"),
            426 => {
                // The status alone says "too old". Only a service that names
                // nothing but older versions is itself the older side.
                let newest = newest_service_version(response.body().as_deref());
                return ControlError::NoCommonVersion(match newest {
                    Some(newest) if newest < RDV_VERSION => OlderSide::Them,
                    _ => OlderSide::Us,
                });
            }
            _ => {}
        }
    }
    ControlError::Protocol(format!("websocket connect: {error}"))
}

/// The newest version of the rendezvous protocol that the answer to a refused
/// upgrade names (rdv-wire "Versioning").
fn newest_service_version(body: Option<&[u8]>) -> Option<u64> {
    let body: Value = serde_json::from_slice(body?).ok()?;
    let names = body["supported_versions"].as_array()?;
    let number = |name: &Value| name.as_str()?.strip_prefix("rdv-v")?.parse().ok();
    names.iter().filter_map(number).max()
}

pub fn parse_device_token_claims(token: &str) -> Result<DeviceTokenClaims, ControlError> {
    // Renewal reads the same token with the same decoder, so the control
    // session never dials with a token renewal would refuse to read, or the
    // reverse.
    crate::renewal::decode_token_claims(token)
        .map_err(|defect| ControlError::Protocol(format!("invalid device token {defect}")))
}

/// Decode the account claim with the same schema as rendezvous control. Token
/// expiry is intentionally not checked because it ends cloud access, not the
/// identity of the account this device was enrolled into.
pub fn decode_device_token_account_id(token: &str) -> Result<String, ControlError> {
    parse_device_token_claims(token).map(|claims| claims.account_id)
}

pub fn decode_device_token_claims(token: &str) -> Result<DeviceTokenClaims, ControlError> {
    // The expiry is parsed for shape only. It is never compared with local
    // time: rdv-wire.md leaves expiry to the service, and a device clock that
    // runs fast would otherwise refuse to dial with a token the service still
    // accepts, and no renewal would follow.
    let claims = parse_device_token_claims(token)
        .map_err(|error| ControlError::LocalCredential(error.to_string()))?;
    claims.expires_at_ms.parse_u64().map_err(|_| {
        ControlError::LocalCredential("invalid device token expires_at_ms".to_string())
    })?;
    Ok(claims)
}

#[cfg(test)]
mod seq_bound_tests {
    use super::*;

    #[test]
    fn sequence_numbers_stop_at_two_to_the_53_minus_one() {
        assert_eq!(
            decimal_u64("server_seq", "9007199254740991").unwrap(),
            MAX_RENDEZVOUS_SEQ
        );
        assert!(matches!(
            decimal_u64("server_seq", "9007199254740992"),
            Err(ControlError::Protocol(message)) if message.contains("above 2^53 - 1")
        ));
    }
}
