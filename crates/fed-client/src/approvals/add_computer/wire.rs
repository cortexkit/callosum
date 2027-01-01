use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RequestState {
    Open,
    Taken,
    Declined,
    Approved,
    Ended,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AddState {
    Waiting,
    Ready,
    Joined,
    Cancelled,
    Expired,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Macos,
    Windows,
    Linux,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Linux => "linux",
        }
    }
}

/// What the service saw when comparing addresses; the location is only its guess.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Network {
    Same,
    Other {
        city: Option<String>,
        country: Option<String>,
    },
}

impl Network {
    fn read(value: Option<NetworkFields>) -> Result<Self, Failure> {
        Ok(match value {
            Some(NetworkFields {
                kind: Some(kind), ..
            }) if kind == "same" => Self::Same,
            Some(NetworkFields {
                kind: Some(kind),
                city,
                country,
            }) if kind == "other" => Self::Other {
                city: city.map(decode).transpose()?,
                country: country.map(decode).transpose()?,
            },
            _ => Self::Other {
                city: None,
                country: None,
            },
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct Taken {
    #[serde(deserialize_with = "ulid")]
    pub request_id: String,
    #[serde(deserialize_with = "small_message")]
    pub m0: Vec<u8>,
    #[serde(deserialize_with = "time")]
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct Message {
    pub n: u8,
    #[serde(deserialize_with = "small_message")]
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Read {
    pub request_id: String,
    pub state: RequestState,
    pub expires_at_ms: u64,
    pub messages: Vec<Message>,
    pub network: Network,
}

#[derive(Deserialize)]
struct NetworkFields {
    kind: Option<Value>,
    city: Option<Value>,
    country: Option<Value>,
}

#[derive(Deserialize)]
pub(super) struct WireRead {
    request_id: String,
    state: RequestState,
    #[serde(deserialize_with = "time")]
    expires_at_ms: u64,
    messages: Vec<Message>,
    network: Option<NetworkFields>,
}

impl WireRead {
    pub(super) fn checked(self, request_id: &str, after: Option<u8>) -> Result<Read, Failure> {
        let mut previous = after.unwrap_or(0);
        if self.request_id != request_id
            || !self.messages.iter().all(|message| {
                let valid = matches!(message.n, 2 | 4) && message.n > previous;
                previous = message.n;
                valid
            })
        {
            return Err(Failure::InvalidReply);
        }
        Ok(Read {
            request_id: self.request_id,
            state: self.state,
            expires_at_ms: self.expires_at_ms,
            messages: self.messages,
            network: Network::read(self.network)?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AddView {
    pub request_id: String,
    pub account: String,
    pub device_id: String,
    pub name: String,
    pub platform: Platform,
    /// The signed network decision, not a location report.
    pub network: DecisionNetwork,
    pub state: AddState,
    #[serde(deserialize_with = "time")]
    pub approved_at_ms: u64,
    #[serde(deserialize_with = "time")]
    pub works_at_ms: u64,
    pub approved_by: ApprovedBy,
}

impl AddView {
    pub(super) fn is_valid(&self) -> bool {
        valid_id(&self.request_id)
            && valid_id(&self.account)
            && self.device_id.parse::<X25519PublicKey>().is_ok()
            && self
                .approved_by
                .device_id
                .parse::<X25519PublicKey>()
                .is_ok()
            && PairMetadata::new(&self.name, self.platform.as_str(), None, Vec::new()).is_ok()
            && Decimal::try_from(self.approved_at_ms).is_ok()
            && Decimal::try_from(self.works_at_ms).is_ok()
            && self.works_at_ms.checked_sub(self.approved_at_ms) == Some(self.network.wait_ms())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct ApprovedBy {
    pub device_id: String,
    pub name: String,
}

#[derive(Deserialize)]
pub(super) struct AddResult {
    pub(super) add: AddView,
}

#[derive(Deserialize)]
pub(super) struct Adds {
    pub(super) adds: Vec<AddView>,
}

#[derive(Deserialize)]
pub(super) struct ActionChallenge {
    pub(super) challenge_id: String,
    pub(super) nonce: String,
    pub(super) expires_at_ms: String,
    pub(super) account: String,
    pub(super) lifecycle_generation: String,
    pub(super) request_id: String,
    pub(super) action: Action,
    pub(super) name: String,
    pub(super) platform: Platform,
    pub(super) network: DecisionNetwork,
    pub(super) wait_ms: String,
    pub(super) m0_sha256: String,
    pub(super) target_approval_fingerprint: String,
    pub(super) approver_device_id: String,
    pub(super) approver_generation: String,
    pub(super) actor_key_id: String,
    pub(super) transcript: String,
}

#[derive(Deserialize)]
pub(super) struct RefusalBody {
    error: String,
    #[serde(default, deserialize_with = "retry_seconds")]
    retry_after_s: Option<u64>,
}

impl RefusalBody {
    pub(super) fn read(status: u16, body: Value, headers: &header::HeaderMap) -> Failure {
        let Ok(body) = decode::<Self>(body) else {
            return Failure::InvalidReply;
        };
        let code = body.error;
        if code.is_empty()
            || code.len() > 64
            || !code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Failure::InvalidReply;
        }
        let mut after = headers.get_all(header::RETRY_AFTER).iter();
        let header_secs = match after.next() {
            Some(value) => match value.to_str().ok().and_then(decimal) {
                Some(seconds) if after.next().is_none() => Some(seconds),
                _ => return Failure::InvalidReply,
            },
            None => None,
        };
        if matches!((body.retry_after_s, header_secs), (Some(body), Some(header)) if body != header)
        {
            return Failure::InvalidReply;
        }
        Failure::Refused(Refusal {
            kind: refusal_kind(status, code),
            retry_after: body.retry_after_s.or(header_secs).map(Duration::from_secs),
        })
    }
}

fn refusal_kind(status: u16, code: String) -> RefusalKind {
    use RefusalKind::*;
    let client_error = (400..500).contains(&status);
    if !client_error && status != 503 {
        return Unknown(code);
    }
    match code.as_str() {
        "not_found" if status == 404 => NotOffered,
        "approval_unavailable" => ApprovalUnavailable,
        "add_busy" => AddBusy,
        "activation_pending" => ActivationPending,
        _ if !client_error => Unknown(code),
        "add_not_found" => AddNotFound,
        "bad_request" => BadRequest,
        "invalid_request" => InvalidRequest,
        "auth_failed" => AuthFailed,
        "device_token_expired" => DeviceTokenExpired,
        "revoked" => Revoked,
        "approver_removed" => ApproverRemoved,
        "account_deleted" => AccountDeleted,
        "account_not_active" => AccountNotActive,
        "device_approval_required" => DeviceApprovalRequired,
        "companion_not_allowed" if status == 403 => CompanionNotAllowed,
        "add_conflict" => AddConflict,
        "enroll_limit" => EnrollLimit,
        "key_limit" => KeyLimit,
        "account_deletion_pending" => AccountDeletionPending,
        "network_differs" => NetworkDiffers,
        "enrolled_elsewhere" => EnrolledElsewhere,
        "enroll_conflict" => EnrollConflict,
        "key_retired" => KeyRetired,
        "rate_limited" => RateLimited,
        "add_limit" => AddLimit,
        "challenge_limit" => ChallengeLimit,
        "payload_too_large" => PayloadTooLarge,
        "signature_invalid" => SignatureInvalid,
        "challenge_expired" => ChallengeExpired,
        "challenge_spent" => ChallengeSpent,
        "approver_changed" => ApproverChanged,
        "sequence_exhausted" => SequenceExhausted,
        "enrollment_not_found" => EnrollmentNotFound,
        "enrollment_cancelled" => EnrollmentCancelled,
        "enrollment_already_active" => EnrollmentAlreadyActive,
        "enrollment_conflict" => EnrollmentConflict,
        _ => Unknown(code),
    }
}

pub(super) fn decimal(text: &str) -> Option<u64> {
    text.parse::<Decimal>().ok()?;
    text.parse().ok()
}

pub(super) fn decode<T: DeserializeOwned>(body: Value) -> Result<T, Failure> {
    serde_json::from_value(body).map_err(|_| Failure::InvalidReply)
}

fn retry_seconds<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(d).map(Some)
}

fn time<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    decimal(&String::deserialize(d)?).ok_or_else(|| serde::de::Error::custom("invalid time"))
}

fn ulid<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let id = String::deserialize(d)?;
    if valid_id(&id) {
        Ok(id)
    } else {
        Err(serde::de::Error::custom("invalid request id"))
    }
}

fn small_message<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let encoded = String::deserialize(d)?;
    if !encoded.is_empty() && encoded.len() <= (4 * SMALL_MESSAGE).div_ceil(3) {
        if let Ok(bytes) = URL_SAFE_NO_PAD.decode(&encoded) {
            if bytes.len() <= SMALL_MESSAGE && URL_SAFE_NO_PAD.encode(&bytes) == encoded {
                return Ok(bytes);
            }
        }
    }
    Err(serde::de::Error::custom("invalid exchange message"))
}
