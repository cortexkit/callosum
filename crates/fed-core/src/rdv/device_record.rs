//! Fed-cloud-signed A4 device-record assertions.
//!
//! A4 uses the rdv-wire payload digest and signature construction, but has its
//! own key domain. It is deliberately separate from account-signed registry
//! envelopes so that an account key cannot be accepted as a fed assertion.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::canonical_payload_digest;

/// A4 is intentionally long-lived relative to a per-call assertion.
pub const A4_TTL_MS: u64 = 3_600_000;
/// The shared wall-clock tolerance for A4 temporal checks.
pub const CLOCK_SKEW_MS: u64 = 30_000;
pub const DEVICE_RECORD_TYP: &str = "device_record";
pub const DEVICE_RECORD_ALG: &str = "EdDSA";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FedCloudKeyPin {
    pub key_id: String,
    pub ed25519_pubkey_hex: String,
}

impl FedCloudKeyPin {
    pub fn new(key_id: impl Into<String>, ed25519_pubkey_hex: impl Into<String>) -> Self {
        Self {
            key_id: key_id.into(),
            ed25519_pubkey_hex: ed25519_pubkey_hex.into(),
        }
    }

    fn verifying_key(&self) -> Result<VerifyingKey, DeviceRecordError> {
        let bytes =
            hex::decode(&self.ed25519_pubkey_hex).map_err(|_| DeviceRecordError::WrongKey {
                field: "ed25519_pubkey_hex".to_string(),
                reason: "fed cloud public key is not hexadecimal".to_string(),
            })?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| DeviceRecordError::WrongKey {
            field: "ed25519_pubkey_hex".to_string(),
            reason: "fed cloud public key must be 32 bytes".to_string(),
        })?;
        VerifyingKey::from_bytes(&bytes).map_err(|_| DeviceRecordError::WrongKey {
            field: "ed25519_pubkey_hex".to_string(),
            reason: "fed cloud public key is not a valid Ed25519 key".to_string(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct FedCloudSigningKeyPair {
    key_id: String,
    signing: SigningKey,
}

impl FedCloudSigningKeyPair {
    pub fn from_seed(key_id: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn pin(&self) -> FedCloudKeyPin {
        FedCloudKeyPin::new(
            self.key_id.clone(),
            hex::encode(self.signing.verifying_key().to_bytes()),
        )
    }
}

/// Numeric values are decimal strings on rdv-wire, but stay ergonomic `u64`s
/// in Rust callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub typ: String,
    pub account_ulid: String,
    pub device_x25519: String,
    #[serde(
        serialize_with = "serialize_decimal_u64",
        deserialize_with = "deserialize_decimal_u64"
    )]
    pub device_epoch: u64,
    #[serde(
        serialize_with = "serialize_decimal_u64",
        deserialize_with = "deserialize_decimal_u64"
    )]
    pub iat_ms: u64,
    #[serde(
        serialize_with = "serialize_decimal_u64",
        deserialize_with = "deserialize_decimal_u64"
    )]
    pub exp_ms: u64,
}

impl DeviceRecord {
    pub fn new(
        account_ulid: impl Into<String>,
        device_x25519: impl Into<String>,
        device_epoch: u64,
        iat_ms: u64,
    ) -> Result<Self, DeviceRecordError> {
        let exp_ms = iat_ms
            .checked_add(A4_TTL_MS)
            .ok_or(DeviceRecordError::BadSchema {
                field: "exp_ms".to_string(),
                reason: "iat_ms plus A4_TTL_MS overflows u64".to_string(),
            })?;
        Ok(Self {
            typ: DEVICE_RECORD_TYP.to_string(),
            account_ulid: account_ulid.into(),
            device_x25519: device_x25519.into(),
            device_epoch,
            iat_ms,
            exp_ms,
        })
    }

    pub fn payload_hash(&self) -> Result<[u8; 32], DeviceRecordError> {
        let value = serde_json::to_value(self).map_err(|error| DeviceRecordError::BadSchema {
            field: "record".to_string(),
            reason: format!("cannot serialize record: {error}"),
        })?;
        canonical_payload_digest(&value).map_err(DeviceRecordError::Message)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecordEnvelope {
    #[serde(rename = "type")]
    pub envelope_type: String,
    pub key_id: String,
    pub payload: DeviceRecord,
    pub sig_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RawDeviceRecordEnvelope {
    #[serde(rename = "type", default)]
    envelope_type: Option<String>,
    key_id: String,
    payload: Value,
    sig_hex: String,
    #[serde(default)]
    alg: Option<String>,
}

impl DeviceRecordEnvelope {
    pub fn sign(
        record: DeviceRecord,
        key: &FedCloudSigningKeyPair,
    ) -> Result<Self, DeviceRecordError> {
        let payload =
            serde_json::to_value(&record).map_err(|error| DeviceRecordError::BadSchema {
                field: "record".to_string(),
                reason: format!("cannot serialize record: {error}"),
            })?;
        let digest = canonical_payload_digest(&payload).map_err(DeviceRecordError::Message)?;
        Ok(Self {
            envelope_type: "signed".to_string(),
            key_id: key.key_id.clone(),
            payload: record,
            sig_hex: hex::encode(key.signing.sign(&digest).to_bytes()),
        })
    }

    pub fn to_value(&self) -> Result<Value, DeviceRecordError> {
        serde_json::to_value(self).map_err(|error| {
            DeviceRecordError::Message(super::MessageError::Serde(error.to_string()))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceEpochCheck {
    Fresh,
    Stale,
    ConflictSameEpoch,
}

/// Compare an A4 epoch with the consuming roster's recorded epoch.
///
/// Equal epochs are idempotent only when the prior x25519 payload is supplied
/// and matches. A missing prior payload cannot prove idempotence, so it fails
/// closed rather than silently accepting a possibly conflicting record.
pub fn check_device_epoch(
    record: &DeviceRecord,
    recorded_epoch: Option<u64>,
    recorded_device_x25519: Option<&str>,
) -> Result<DeviceEpochCheck, DeviceRecordError> {
    let Some(recorded_epoch) = recorded_epoch else {
        return Ok(DeviceEpochCheck::Fresh);
    };
    if record.device_epoch < recorded_epoch {
        return Ok(DeviceEpochCheck::Stale);
    }
    if record.device_epoch > recorded_epoch {
        return Ok(DeviceEpochCheck::Fresh);
    }
    match recorded_device_x25519 {
        Some(previous) if previous == record.device_x25519 => Ok(DeviceEpochCheck::Fresh),
        Some(_) => Ok(DeviceEpochCheck::ConflictSameEpoch),
        None => Err(DeviceRecordError::MissingRecordedPayload),
    }
}

/// Verify an A4 envelope without mutating replay state.
///
/// The checks intentionally follow the contract order: optional algorithm
/// allowlist, fed-cloud signature, time, type, and then payload schema.
pub fn verify_device_record(
    envelope: &Value,
    fed_cloud_key: &FedCloudKeyPin,
    now_ms: u64,
) -> Result<DeviceRecord, DeviceRecordError> {
    let raw: RawDeviceRecordEnvelope =
        serde_json::from_value(envelope.clone()).map_err(|error| DeviceRecordError::BadSchema {
            field: "envelope".to_string(),
            reason: format!("malformed signature envelope: {error}"),
        })?;

    if let Some(alg) = raw.alg.as_deref() {
        if alg != DEVICE_RECORD_ALG && alg != "Ed25519" {
            return Err(DeviceRecordError::UnsupportedAlgorithm(alg.to_string()));
        }
    }
    // DEFENCE IN DEPTH, not the signature check. A record sealed under a
    // different key fails `BadSignature` below whether or not this fires --
    // measured, not assumed: deleting this refusal leaves the whole suite green,
    // including the two vendored wrong-key vectors, because both expect exactly
    // `BadSignature` and get it from the verification step.
    //
    // Kept because rejecting on the ANNOUNCED key id refuses before any
    // cryptography runs, and because the two conditions are not the same claim:
    // a mismatched key_id means the record was minted under a key this pin does
    // not name, which stays true even if the signature happens to verify.
    //
    // So do not write a test claiming to fence this -- it would pass identically
    // with the guard gone. If it ever needs to be load-bearing, the vectors would
    // have to distinguish WrongKey from BadSignature, which they deliberately do
    // not: the cross-language contract is that a wrong key is a signature
    // failure, and JS/Swift verifiers cannot report anything finer.
    if raw.key_id != fed_cloud_key.key_id {
        return Err(DeviceRecordError::WrongKey {
            field: "key_id".to_string(),
            reason: "envelope key_id is not the live fed cloud key".to_string(),
        });
    }

    let verifying_key = fed_cloud_key.verifying_key()?;
    let digest = canonical_payload_digest(&raw.payload).map_err(DeviceRecordError::Message)?;
    let signature_bytes = hex::decode(&raw.sig_hex).map_err(|_| DeviceRecordError::BadSignature)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| DeviceRecordError::BadSignature)?;
    verifying_key
        .verify(&digest, &signature)
        .map_err(|_| DeviceRecordError::BadSignature)?;
    if let Some(envelope_type) = raw.envelope_type.as_deref() {
        if envelope_type != "signed" {
            return Err(DeviceRecordError::BadSchema {
                field: "type".to_string(),
                reason: "signature envelope type must be signed".to_string(),
            });
        }
    }

    let payload = raw
        .payload
        .as_object()
        .ok_or(DeviceRecordError::BadSchema {
            field: "payload".to_string(),
            reason: "device record payload must be an object".to_string(),
        })?;
    let iat_ms = required_u64(payload, "iat_ms")?;
    let exp_ms = required_u64(payload, "exp_ms")?;
    if now_ms > exp_ms.saturating_add(CLOCK_SKEW_MS) {
        return Err(DeviceRecordError::Expired { exp_ms, now_ms });
    }
    if now_ms.saturating_add(CLOCK_SKEW_MS) < iat_ms {
        return Err(DeviceRecordError::NotYetValid { iat_ms, now_ms });
    }

    let typ = required_string(payload, "typ")?;
    if typ != DEVICE_RECORD_TYP {
        return Err(DeviceRecordError::WrongTyp(typ.to_string()));
    }

    let record = parse_record_schema(payload)?;
    if record.iat_ms > record.exp_ms {
        return Err(DeviceRecordError::BadSchema {
            field: "exp_ms".to_string(),
            reason: "exp_ms must not precede iat_ms".to_string(),
        });
    }
    if record.exp_ms - record.iat_ms != A4_TTL_MS {
        return Err(DeviceRecordError::BadSchema {
            field: "exp_ms".to_string(),
            reason: "exp_ms - iat_ms must equal A4_TTL_MS".to_string(),
        });
    }
    Ok(record)
}

pub fn verify_device_record_for_account(
    envelope: &Value,
    fed_cloud_key: &FedCloudKeyPin,
    expected_account_ulid: &str,
    now_ms: u64,
) -> Result<DeviceRecord, DeviceRecordError> {
    let record = verify_device_record(envelope, fed_cloud_key, now_ms)?;
    if record.account_ulid != expected_account_ulid {
        return Err(DeviceRecordError::WrongAccount {
            expected: expected_account_ulid.to_string(),
            actual: record.account_ulid,
        });
    }
    Ok(record)
}

/// UNUSED — zero callers repo-wide, and its guard is therefore unreachable by
/// any test or mutation.
///
/// The device binding that actually runs is INLINE in fed-module's
/// `verify_org_transport_binding`, which compares `record.device_x25519` against
/// the LIVE SESSION STATIC rather than against a caller-supplied expectation.
/// That is the stronger check for the org plane: the expectation cannot be
/// chosen by whoever presents the record.
///
/// Kept rather than deleted because it is the natural helper for any consumer
/// that has an expected device key from another source, and because deleting a
/// verification helper is the kind of tidy-up that gets reverted under time
/// pressure with a hand-rolled comparison in its place. But do not read its
/// existence as coverage: nothing calls it, so nothing tests it.
pub fn verify_device_record_for_device(
    envelope: &Value,
    fed_cloud_key: &FedCloudKeyPin,
    expected_device_x25519: &str,
    now_ms: u64,
) -> Result<DeviceRecord, DeviceRecordError> {
    let record = verify_device_record(envelope, fed_cloud_key, now_ms)?;
    if record.device_x25519 != expected_device_x25519 {
        return Err(DeviceRecordError::WrongDevice {
            expected: expected_device_x25519.to_string(),
            actual: record.device_x25519,
        });
    }
    Ok(record)
}

fn parse_record_schema(payload: &Map<String, Value>) -> Result<DeviceRecord, DeviceRecordError> {
    let account_ulid = required_string(payload, "account_ulid")?;
    if account_ulid.is_empty() {
        return Err(DeviceRecordError::BadSchema {
            field: "account_ulid".to_string(),
            reason: "account_ulid must not be empty".to_string(),
        });
    }
    let device_x25519 = required_string(payload, "device_x25519")?;
    validate_hex_field(device_x25519, "device_x25519", 32)?;
    Ok(DeviceRecord {
        typ: required_string(payload, "typ")?.to_string(),
        account_ulid: account_ulid.to_string(),
        device_x25519: device_x25519.to_string(),
        device_epoch: required_u64(payload, "device_epoch")?,
        iat_ms: required_u64(payload, "iat_ms")?,
        exp_ms: required_u64(payload, "exp_ms")?,
    })
}

fn required_string<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> Result<&'a str, DeviceRecordError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or(DeviceRecordError::BadSchema {
            field: field.to_string(),
            reason: "required field must be a string".to_string(),
        })
}

fn required_u64(
    object: &Map<String, Value>,
    field: &'static str,
) -> Result<u64, DeviceRecordError> {
    let raw = required_string(object, field)?;
    if raw != "0" && (raw.starts_with('0') || !raw.bytes().all(|byte| byte.is_ascii_digit())) {
        return Err(DeviceRecordError::BadSchema {
            field: field.to_string(),
            reason: "required field must be an unsigned decimal string".to_string(),
        });
    }
    raw.parse::<u64>()
        .map_err(|_| DeviceRecordError::BadSchema {
            field: field.to_string(),
            reason: "required field must be an unsigned decimal string".to_string(),
        })
}

fn validate_hex_field(
    raw: &str,
    field: &'static str,
    bytes: usize,
) -> Result<(), DeviceRecordError> {
    if raw.len() != bytes * 2
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(DeviceRecordError::BadSchema {
            field: field.to_string(),
            reason: "required field must be lowercase hex of the expected length".to_string(),
        });
    }
    Ok(())
}

fn serialize_decimal_u64<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&value.to_string())
}

fn deserialize_decimal_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    struct DecimalVisitor;
    impl<'de> de::Visitor<'de> for DecimalVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an unsigned decimal string")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            if value != "0"
                && (value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit()))
            {
                return Err(E::custom("invalid unsigned decimal string"));
            }
            value
                .parse::<u64>()
                .map_err(|_| E::custom("invalid unsigned decimal string"))
        }
    }
    deserializer.deserialize_str(DecimalVisitor)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceRecordError {
    UnsupportedAlgorithm(String),
    WrongKey { field: String, reason: String },
    BadSignature,
    Expired { exp_ms: u64, now_ms: u64 },
    NotYetValid { iat_ms: u64, now_ms: u64 },
    WrongTyp(String),
    BadSchema { field: String, reason: String },
    WrongAccount { expected: String, actual: String },
    WrongDevice { expected: String, actual: String },
    MissingRecordedPayload,
    Message(super::MessageError),
}

impl fmt::Display for DeviceRecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithm(algorithm) => {
                write!(formatter, "unsupported A4 algorithm: {algorithm}")
            }
            Self::WrongKey { field, reason } => {
                write!(formatter, "wrong fed cloud key ({field}): {reason}")
            }
            Self::BadSignature => formatter.write_str("A4 signature verification failed"),
            Self::Expired { exp_ms, now_ms } => {
                write!(formatter, "A4 expired at {exp_ms} (now {now_ms})")
            }
            Self::NotYetValid { iat_ms, now_ms } => {
                write!(formatter, "A4 is not valid until {iat_ms} (now {now_ms})")
            }
            Self::WrongTyp(actual) => write!(formatter, "wrong A4 typ: {actual}"),
            Self::BadSchema { field, reason } => {
                write!(formatter, "bad A4 schema in {field}: {reason}")
            }
            Self::WrongAccount { expected, actual } => write!(
                formatter,
                "A4 account mismatch: expected {expected}, got {actual}"
            ),
            Self::WrongDevice { expected, actual } => write!(
                formatter,
                "A4 device mismatch: expected {expected}, got {actual}"
            ),
            Self::MissingRecordedPayload => {
                formatter.write_str("equal A4 epoch requires the recorded device payload")
            }
            Self::Message(error) => write!(formatter, "A4 message error: {error}"),
        }
    }
}

impl std::error::Error for DeviceRecordError {}

impl From<super::MessageError> for DeviceRecordError {
    fn from(value: super::MessageError) -> Self {
        Self::Message(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SEED: [u8; 32] = [0x42; 32];
    const DEVICE: &str = "11";

    fn key() -> FedCloudSigningKeyPair {
        FedCloudSigningKeyPair::from_seed("fed-test", SEED)
    }

    fn record(iat_ms: u64) -> DeviceRecord {
        DeviceRecord::new("acct", format!("{DEVICE:0<64}"), 3, iat_ms).unwrap()
    }

    fn envelope_value(record: DeviceRecord) -> Value {
        DeviceRecordEnvelope::sign(record, &key())
            .unwrap()
            .to_value()
            .unwrap()
    }

    #[test]
    fn signs_and_verifies_with_decimal_string_numeric_fields() {
        let value = envelope_value(record(1_000_000));
        let parsed = verify_device_record(&value, &key().pin(), 1_000_001).unwrap();
        assert_eq!(parsed.device_epoch, 3);
        assert_eq!(value["payload"]["device_epoch"], "3");
    }

    #[test]
    fn verification_order_keeps_bad_signature_before_expiry() {
        let mut value = envelope_value(record(1_000_000));
        value["payload"]["exp_ms"] = json!("100");
        assert_eq!(
            verify_device_record(&value, &key().pin(), 2_000_000),
            Err(DeviceRecordError::BadSignature)
        );
    }

    /// A record sealed by the fed cloud key for some OTHER purpose must not be
    /// accepted as a device record.
    ///
    /// `typ` is INSIDE the signed payload, so this is not reachable by editing an
    /// envelope in flight -- it requires an artifact the cloud key actually
    /// signed. That is exactly the case worth refusing: the check is domain
    /// separation, and its value appears the moment that key signs a second
    /// payload shape. Today it signs only device records, so nothing else can
    /// currently be replayed here; this fences the guard before that stops being
    /// true, since the failure would otherwise be a valid signature carrying the
    /// wrong meaning.
    #[test]
    fn a_correctly_sealed_record_of_another_type_is_refused() {
        let mut foreign = record(1_000_000);
        foreign.typ = "session_grant".to_string();
        let value = envelope_value(foreign);

        // Precondition, not decoration: assert the artifact's signature VERIFIES,
        // so the refusal below cannot be a signature failure wearing the right
        // error's name.
        let parsed: DeviceRecordEnvelope = serde_json::from_value(value.clone()).unwrap();
        let digest = canonical_payload_digest(&serde_json::to_value(&parsed.payload).unwrap())
            .expect("payload must serialize");
        let signature =
            Signature::from_slice(&hex::decode(&parsed.sig_hex).unwrap()).expect("signature bytes");
        key()
            .pin()
            .verifying_key()
            .unwrap()
            .verify(&digest, &signature)
            .expect("the foreign-typ record must be genuinely signed by the pinned key");

        assert_eq!(
            verify_device_record(&value, &key().pin(), 1_000_001),
            Err(DeviceRecordError::WrongTyp("session_grant".to_string())),
            "a genuinely sealed record of another type must be refused on typ"
        );

        // Positive control: the same construction with the real typ is accepted,
        // so this cannot pass against a verifier that refuses everything.
        assert!(
            verify_device_record(&envelope_value(record(1_000_000)), &key().pin(), 1_000_001)
                .is_ok()
        );
    }

    /// The announced algorithm is refused when it is not Ed25519, and its ABSENCE
    /// is accepted.
    ///
    /// `alg` sits OUTSIDE the signed payload (the digest covers `payload` only),
    /// so it is editable in flight and cannot be trusted. It is also not
    /// dispatched on: verification is unconditionally Ed25519 against the pinned
    /// key. So this guard admits nothing on its own -- a record announcing
    /// another algorithm while genuinely sealed with Ed25519 would still verify
    /// with the guard gone.
    ///
    /// It is fenced anyway because it is the FIRST check in the function, so no
    /// earlier refusal can answer for it, and because the property it states --
    /// this verifier accepts Ed25519 records and nothing else -- becomes
    /// load-bearing the moment `alg` is ever used to select a verifier. Absence
    /// is accepted deliberately: an omitted claim is not a claim of a different
    /// algorithm, and the signature check is the real gate either way.
    #[test]
    fn the_announced_algorithm_must_be_ed25519_or_absent() {
        let value = envelope_value(record(1_000_000));
        let pin = key().pin();

        let mut foreign_alg = value.clone();
        foreign_alg["alg"] = json!("RS256");
        assert_eq!(
            verify_device_record(&foreign_alg, &pin, 1_000_001),
            Err(DeviceRecordError::UnsupportedAlgorithm("RS256".to_string())),
            "a record announcing another algorithm must be refused"
        );

        let mut declared_alg = value.clone();
        declared_alg["alg"] = json!("Ed25519");
        assert!(
            verify_device_record(&declared_alg, &pin, 1_000_001).is_ok(),
            "an explicit Ed25519 claim must be accepted"
        );

        assert!(
            verify_device_record(&value, &pin, 1_000_001).is_ok(),
            "an omitted alg must be accepted -- absence is not a claim of another algorithm"
        );
    }

    /// A record whose validity has not begun is refused, and the skew allowance
    /// is applied rather than ignored.
    ///
    /// Both arms matter and they fail in opposite directions: dropping the guard
    /// admits a record minted for the future (usable indefinitely before its
    /// window), while dropping the skew allowance rejects legitimate records
    /// whenever the signer's clock runs marginally ahead of ours -- an outage on
    /// the authority path rather than a leak.
    #[test]
    fn a_record_that_is_not_yet_valid_is_refused_outside_the_skew_allowance() {
        let iat_ms = 1_000_000;
        let value = envelope_value(record(iat_ms));

        // Comfortably before the window, beyond any skew allowance.
        let now_ms = iat_ms - CLOCK_SKEW_MS - 1;
        assert_eq!(
            verify_device_record(&value, &key().pin(), now_ms),
            Err(DeviceRecordError::NotYetValid { iat_ms, now_ms }),
            "a record minted for the future must be refused before its window opens"
        );

        // Inside the skew allowance: still before iat, and accepted. This is the
        // arm that fails if the allowance is dropped from the comparison.
        assert!(
            verify_device_record(&value, &key().pin(), iat_ms - CLOCK_SKEW_MS + 1).is_ok(),
            "a record within the skew allowance must still be accepted"
        );
    }

    #[test]
    fn equal_epoch_requires_same_device_payload() {
        let fresh = record(1);
        assert_eq!(
            check_device_epoch(&fresh, Some(3), Some(&fresh.device_x25519)),
            Ok(DeviceEpochCheck::Fresh)
        );
        let mut conflicting = fresh.clone();
        conflicting.device_x25519 = "22".repeat(32);
        assert_eq!(
            check_device_epoch(&conflicting, Some(3), Some(&fresh.device_x25519)),
            Ok(DeviceEpochCheck::ConflictSameEpoch)
        );
        assert_eq!(
            check_device_epoch(&fresh, Some(3), None),
            Err(DeviceRecordError::MissingRecordedPayload)
        );
    }
}
