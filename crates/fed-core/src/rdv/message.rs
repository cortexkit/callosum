//! rdv-wire message vocabulary, signing, PoP helpers, and pipe tokens.

use std::{error::Error, fmt, net::SocketAddr, str::FromStr};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{
    de::{self, DeserializeOwned},
    Deserialize, Serialize,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use zeroize::Zeroize;

use crate::identity::{
    reject_zero_secret, CloudSigner, IdentityProvider, ProviderError, PublicKey, ED25519_KEY_LEN,
    KEY_LEN,
};
use crate::strict_json::MAX_SAFE_INT as MAX_SAFE_INTEGER;

use super::approval_notices::*;
use super::json;

type HmacSha256 = Hmac<Sha256>;

const POP_HMAC_DOMAIN: &[u8] = b"rdv-v1 pop";
const PIPE_TOKEN_DOMAIN: &[u8] = b"rdv-v1 pipe-token";
const PIPE_TOKEN_LAYOUT_VERSION: u8 = 0x01;
const PIPE_TOKEN_BODY_LEN: usize = 92;
const PIPE_TOKEN_TOTAL_LEN: usize = PIPE_TOKEN_BODY_LEN + 32;
/// Maximum number of devices in a registry snapshot.
pub const MAX_REGISTRY_DEVICES: usize = 50;

/// Maximum number of capability tokens in a registry row or replacement list.
pub const MAX_REGISTRY_CAPABILITIES: usize = 8;
/// A live developer computer held 14 non-loopback addresses, including six public
/// IPv6 addresses on one interface during prefix rotation (three old addresses
/// were deprecated). Sixteen leaves ordinary hosts headroom while keeping each
/// candidate kind to only a few KiB of bounded JSON.
pub const MAX_LAN_CANDIDATES: usize = 16;
pub const MAX_PUBLIC_CANDIDATES: usize = 16;
/// A relay endpoint is minted by the service as a single authoritative endpoint,
/// so the registry needs room for one rather than an enumerated relay list.
pub const MAX_RELAY_CANDIDATES: usize = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct DecimalString(String);

impl DecimalString {
    pub fn new(raw: impl Into<String>) -> Result<Self, MessageError> {
        let raw = raw.into();
        let bytes = raw.as_bytes();
        let valid = bytes == b"0"
            || matches!(bytes.first(), Some(b'1'..=b'9'))
                && bytes[1..].iter().all(u8::is_ascii_digit);
        if valid {
            Ok(Self(raw))
        } else {
            Err(MessageError::Validation(
                "decimal-string field must be '0' or a non-zero digit followed by ASCII digits"
                    .into(),
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn parse_u64(&self) -> Result<u64, MessageError> {
        self.0
            .parse::<u64>()
            .map_err(|e| MessageError::Validation(format!("decimal-string out of range: {e}")))
    }
}

impl<'de> Deserialize<'de> for DecimalString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for DecimalString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<u64> for DecimalString {
    fn from(value: u64) -> Self {
        Self(value.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSigningKeyPin {
    pub key_id: String,
    pub ed25519_pubkey_hex: String,
}

impl AccountSigningKeyPin {
    pub fn verifying_key(&self) -> Result<VerifyingKey, EnvelopeVerificationError> {
        let bytes = decode_hex::<ED25519_KEY_LEN>(&self.ed25519_pubkey_hex, "ed25519_pubkey_hex")
            .map_err(EnvelopeVerificationError::Message)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|e| {
            EnvelopeVerificationError::Message(MessageError::Crypto(format!(
                "invalid account signing public key: {e}"
            )))
        })?;
        // A small-order public key verifies forged signatures for every
        // message under a non-strict check, so it can never be a real signer.
        if key.is_weak() {
            return Err(EnvelopeVerificationError::Message(MessageError::Crypto(
                "invalid account signing public key: small-order point".into(),
            )));
        }
        Ok(key)
    }
}

#[derive(Debug, Clone)]
pub struct AccountSigningKeyPair {
    key_id: String,
    signing: SigningKey,
}

impl AccountSigningKeyPair {
    pub fn from_seed(key_id: impl Into<String>, seed: [u8; ED25519_KEY_LEN]) -> Self {
        Self {
            key_id: key_id.into(),
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn pin(&self) -> AccountSigningKeyPin {
        AccountSigningKeyPin {
            key_id: self.key_id.clone(),
            ed25519_pubkey_hex: hex::encode(self.signing.verifying_key().to_bytes()),
        }
    }

    pub fn sign_value(&self, payload: &Value) -> Result<String, MessageError> {
        let digest = canonical_payload_digest(payload)?;
        Ok(hex::encode(self.signing.sign(&digest).to_bytes()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateKind {
    Lan,
    Public,
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PipeSide {
    A,
    B,
}

impl PipeSide {
    fn as_u8(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    fn from_u8(raw: u8) -> Result<Self, PipeTokenError> {
        match raw {
            0 => Ok(Self::A),
            1 => Ok(Self::B),
            _ => Err(PipeTokenError::WrongSide),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateProvenance {
    Observed,
    SelfReported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub kind: CandidateKind,
    pub provenance: CandidateProvenance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    pub generation: DecimalString,
    pub observed_at_ms: DecimalString,
    pub expires_at_ms: DecimalString,
}

impl Candidate {
    fn validate(&self) -> Result<(), MessageError> {
        match self.kind {
            CandidateKind::Relay => {
                if self.addr.is_some() {
                    return Err(MessageError::Validation(
                        "relay candidates must not carry an addr".into(),
                    ));
                }
            }
            CandidateKind::Lan | CandidateKind::Public => {
                let addr = self.addr.as_deref().ok_or_else(|| {
                    MessageError::Validation("lan/public candidates must carry an addr".into())
                })?;
                parse_socket_addr(addr)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRow {
    pub x25519_pubkey_hex: String,
    pub ed25519_pubkey_hex: String,
    pub name: String,
    pub platform: String,
    /// Worker-attested routing hints, never admission or trust gates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    pub candidates: Vec<Candidate>,
    pub last_seen_ms: DecimalString,
    pub online: bool,
    pub reenrolled_after_tombstone: bool,
    /// The enrollment ID identifies the worker's current live enrollment
    /// lineage. It may be empty when reading data written by older workers that
    /// did not store an enrollment ID.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub enrollment_id: String,
    /// The generation through which this enrollment lineage has been
    /// superseded. None means the data came from a legacy worker without this
    /// capability; do not interpret None as generation 0.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_u64_decimal"
    )]
    pub supersession_generation: Option<DecimalString>,
}

impl RegistryRow {
    fn validate(&self) -> Result<(), MessageError> {
        validate_candidates(&self.candidates)?;
        self.validate_structure()
    }

    /// Every row check except the candidate list, which [`Self::validate`]
    /// covers through `validate_candidates` (cap and per-candidate shape).
    /// Kept apart so a caller that must judge the candidate count separately,
    /// such as the tolerant snapshot parser, checks each candidate exactly
    /// once instead of parsing every address again here.
    fn validate_structure(&self) -> Result<(), MessageError> {
        validate_x25519_pubkey_hex(&self.x25519_pubkey_hex, "registry row x25519_pubkey_hex")?;
        // Spelling only: exactly 64 lowercase hex characters, the form the
        // account service always sends. Whether the key is a usable curve
        // point is not checked, because the service does not check it either,
        // and refusing a row on a rule it does not enforce could drop a live
        // device. Anything that verifies a signature with this key already
        // fails on a bad point.
        if self.ed25519_pubkey_hex.len() != 64
            || !self
                .ed25519_pubkey_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(MessageError::Validation(
                "registry row ed25519_pubkey_hex must be exactly 64 lowercase hex characters"
                    .into(),
            ));
        }
        validate_capabilities(&self.capabilities)?;
        if let Some(generation) = &self.supersession_generation {
            // Cannot fail on decoded input: `deserialize_optional_u64_decimal`
            // already refused, while decoding, any value that does not fit a
            // u64. Kept as a second check in case that deserializer changes.
            generation.parse_u64()?;
            if self.enrollment_id.is_empty() {
                return Err(MessageError::Validation(
                    "registry row with supersession_generation must carry enrollment_id".into(),
                ));
            }
        } else if !self.enrollment_id.is_empty() {
            return Err(MessageError::Validation(
                "registry row with enrollment_id must carry supersession_generation".into(),
            ));
        }
        Ok(())
    }

    fn candidate_cap_exceeded(&self) -> bool {
        candidate_counts_exceed_caps(&self.candidates)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanCandidate {
    pub addr: String,
}

impl LanCandidate {
    fn validate(&self) -> Result<(), MessageError> {
        parse_socket_addr(&self.addr)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicCandidate {
    pub addr: String,
}

impl PublicCandidate {
    fn validate(&self) -> Result<(), MessageError> {
        parse_socket_addr(&self.addr)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeBody {
    pub challenge_id: String,
    pub nonce: String,
    pub server_eph_x25519_pubkey: String,
    pub expires_at_ms: DecimalString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollChallengeRequest {
    pub x25519_pubkey_hex: String,
    pub ed25519_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_seal_pubkey_hex: Option<String>,
    pub device_name: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signin_context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    pub challenge_id: String,
    pub ed25519_sig_hex: String,
    pub x25519_proof_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_sig_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentResponse {
    pub device_token: String,
    pub token_expires_at_ms: DecimalString,
    pub account_signing_key: AccountSigningKeyPin,
    pub registry_snapshot: RawSignedEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClientMessage {
    #[serde(rename = "hello")]
    Hello(Hello),
    #[serde(rename = "relay_hello")]
    RelayHello(RelayHello),
    #[serde(rename = "candidate_update")]
    CandidateUpdate(CandidateUpdate),
    #[serde(rename = "connect_request")]
    ConnectRequest(ConnectRequest),
    #[serde(rename = "connect_accept")]
    ConnectAccept(ConnectAccept),
    #[serde(rename = "relay_open")]
    RelayOpen(RelayOpen),
    #[serde(rename = "tombstone_ack")]
    TombstoneAck(TombstoneAck),
    #[serde(rename = "device_joined_ack")]
    DeviceJoinedAck(DeviceJoinedAck),
    #[serde(rename = "device_approval_ack")]
    DeviceApprovalAck(DeviceApprovalAck),
    #[serde(rename = "computer_added_ack")]
    ComputerAddedAck(super::ComputerAddedAck),
    #[serde(rename = "device_removal_ack")]
    DeviceRemovalAck(DeviceRemovalAck),
    #[serde(rename = "device_merge_ack")]
    DeviceMergeAck(DeviceMergeAck),
    #[serde(rename = "account_deletion_ack")]
    AccountDeletionAck(AccountDeletionAck),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub seq: DecimalString,
    pub challenge_id: String,
    pub ed25519_sig_hex: String,
    pub x25519_proof_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayHello {
    pub challenge_id: String,
    pub ed25519_sig_hex: String,
    pub x25519_proof_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateUpdate {
    pub seq: DecimalString,
    pub listen_port: DecimalString,
    #[serde(default)]
    pub lan_candidates: Vec<LanCandidate>,
    #[serde(default)]
    pub public_candidates: Vec<PublicCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectRequest {
    pub seq: DecimalString,
    pub to: String,
    pub offer_nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectAccept {
    pub seq: DecimalString,
    pub offer_nonce: String,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayOpen {
    pub seq: DecimalString,
    pub to: String,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TombstoneAck {
    pub seq: DecimalString,
    pub x25519_pubkey_hex: String,
    pub generation: DecimalString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceJoinedAck {
    pub seq: DecimalString,
    pub join_event_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServerMessage {
    #[serde(rename = "hello_challenge")]
    HelloChallenge(HelloChallenge),
    #[serde(rename = "relay_challenge")]
    RelayChallenge(RelayChallenge),
    #[serde(rename = "relay_grant")]
    RelayGrant(RelayGrant),
    #[serde(rename = "relay_ready")]
    RelayReady(RelayReady),
    #[serde(rename = "refusal")]
    Refusal(Refusal),
    #[serde(rename = "signed")]
    Signed(RawSignedEnvelope),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub server_eph_x25519_pubkey: String,
    pub expires_at_ms: DecimalString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub server_eph_x25519_pubkey: String,
    pub expires_at_ms: DecimalString,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayGrant {
    pub server_seq: DecimalString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of_seq: Option<String>,
    pub pipe_id: String,
    pub relay_url: String,
    pub pipe_token: String,
    pub side: PipeSide,
    pub peer: String,
    pub issued_at_ms: DecimalString,
    pub expires_at_ms: DecimalString,
}

impl std::fmt::Debug for RelayGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayGrant")
            .field("server_seq", &self.server_seq)
            .field("of_seq", &self.of_seq)
            .field("pipe_id", &self.pipe_id)
            .field("relay_url", &self.relay_url)
            .field("pipe_token", &"[REDACTED]")
            .field("side", &self.side)
            .field("peer", &self.peer)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayReady {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_seq: Option<DecimalString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub server_seq: DecimalString,
    pub of_type: String,
    pub of_seq: DecimalString,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<DecimalString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSignedEnvelope {
    pub key_id: String,
    pub payload: Value,
    pub sig_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedEnvelope {
    pub key_id: String,
    pub payload: SignedPayload,
    pub sig_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum SignedPayload {
    #[serde(rename = "registry_snapshot")]
    RegistrySnapshot(RegistrySnapshot),
    #[serde(rename = "registry_delta")]
    RegistryDelta(RegistryDelta),
    #[serde(rename = "connect_offer")]
    ConnectOffer(ConnectOffer),
    #[serde(rename = "connect_accepted")]
    ConnectAccepted(ConnectAccepted),
    #[serde(rename = "device_joined")]
    DeviceJoined(DeviceJoined),
    #[serde(rename = "device_joined_receipt")]
    DeviceJoinedReceipt(DeviceJoinedReceipt),
    #[serde(rename = "device_approval_pending")]
    DeviceApprovalPending(DeviceApprovalPending),
    #[serde(rename = "device_approval_resolved")]
    DeviceApprovalResolved(DeviceApprovalResolved),
    #[serde(rename = "computer_added")]
    ComputerAdded(super::ComputerAdded),
    #[serde(rename = "device_removal_pending")]
    DeviceRemovalPending(DeviceRemovalPending),
    #[serde(rename = "device_removal_resolved")]
    DeviceRemovalResolved(DeviceRemovalResolved),
    #[serde(rename = "device_merge_pending")]
    DeviceMergePending(DeviceMergePending),
    #[serde(rename = "device_merge_resolved")]
    DeviceMergeResolved(DeviceMergeResolved),
    #[serde(rename = "account_deletion_pending")]
    AccountDeletionPending(AccountDeletionPending),
    #[serde(rename = "account_deletion_resolved")]
    AccountDeletionResolved(AccountDeletionResolved),
    #[serde(rename = "tombstone")]
    Tombstone(Tombstone),
    #[serde(rename = "resync_required")]
    ResyncRequired(ResyncRequired),
    /// The CKCRED compact JWS is carried verbatim. Fed never re-serializes or
    /// re-signs it: the worker verifies the account signature before fan-out,
    /// and the daemon treats its signed rendezvous envelope as courier proof.
    #[serde(rename = "epoch_push")]
    EpochPush(EpochPush),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochPush {
    pub jws: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpochPushReason {
    Revoked,
    Compromised,
    OrgDissolved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochPushClaims {
    pub org: String,
    pub account: String,
    pub new_epoch: u64,
    pub reason: EpochPushReason,
}

/// Parse the payload of a compact CKCRED JWS without checking its signature.
/// Signature verification belongs to the worker, which has the live account
/// JWKS; the daemon only accepts this parser after the outer rendezvous
/// envelope has authenticated the worker as the courier.
pub fn parse_epoch_push_jws(jws: &str) -> Result<EpochPushClaims, MessageError> {
    let mut parts = jws.split('.');
    let protected = parts
        .next()
        .ok_or_else(|| MessageError::Validation("epoch push must be a compact JWS".into()))?;
    let payload = parts
        .next()
        .ok_or_else(|| MessageError::Validation("epoch push must be a compact JWS".into()))?;
    let signature = parts
        .next()
        .ok_or_else(|| MessageError::Validation("epoch push must be a compact JWS".into()))?;
    if parts.next().is_some() || protected.is_empty() || payload.is_empty() || signature.is_empty()
    {
        return Err(MessageError::Validation(
            "epoch push must have exactly three compact JWS segments".into(),
        ));
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload).map_err(|error| {
        MessageError::Validation(format!("epoch push JWS payload is not base64url: {error}"))
    })?;
    #[derive(Deserialize)]
    struct RawClaims {
        typ: String,
        org: String,
        account: String,
        #[serde(deserialize_with = "deserialize_epoch_push_new_epoch")]
        new_epoch: u64,
        reason: EpochPushReason,
    }
    let claims: RawClaims = serde_json::from_slice(&bytes).map_err(|error| {
        MessageError::Validation(format!("epoch push JWS payload is not JSON: {error}"))
    })?;
    if claims.typ != "epoch_push" {
        return Err(MessageError::Validation(
            "epoch push JWS typ must be epoch_push".into(),
        ));
    }
    // Reject surrounding whitespace rather than trimming it, for the same reason
    // rdv-wire rejects non-NFC strings instead of normalizing them: the bytes on
    // the wire are the canon, and an implementation that silently repairs a
    // claim accepts inputs the spec forbids while looking correct.
    //
    // This also closes a divergence with the worker's verifier, which checks
    // `org.trim()` and then forwards the JWS VERBATIM for this parser to re-read.
    // Its emptiness check therefore constrains a trimmed COPY that never travels,
    // so a padded claim passes there and arrives here unexamined. Refusing it
    // here makes the two implementations accept exactly the same set.
    for (field, value) in [("org", &claims.org), ("account", &claims.account)] {
        if value.is_empty() {
            return Err(MessageError::Validation(format!(
                "epoch push {field} must be non-empty"
            )));
        }
        if value.trim() != value.as_str() {
            return Err(MessageError::Validation(format!(
                "epoch push {field} must not carry leading or trailing whitespace"
            )));
        }
    }
    Ok(EpochPushClaims {
        org: claims.org,
        account: claims.account,
        new_epoch: claims.new_epoch,
        reason: claims.reason,
    })
}

/// Deserialize the epoch_push `new_epoch` claim straight to the internal u64.
///
/// The credential producer serializes this claim as a JSON number, so the number is
/// the canonical wire shape and must parse. A canonical decimal string is also
/// accepted for compatibility with the rest of this vocabulary, which carries
/// integers as decimal strings, and with older emitters. Both shapes normalize to
/// the same u64 here, at the parse boundary, so nothing downstream ever sees the
/// distinction and the float-free discipline holds everywhere past this point.
///
/// Tolerating two shapes for this one claim is deliberate, not an oversight. The
/// claim travels on a revocation message: if the parser refused the shape the
/// producer actually emits, the revocation would be silently dropped and the device
/// would keep serving — failing open. Strictness on this particular field would be
/// unsafe, so the parser accepts the producer's number and the legacy string alike.
/// This tolerance is scoped to this claim only; every other field keeps its strict
/// shape.
///
/// A JSON number is accepted only when it is a non-negative integer no greater than
/// [`MAX_SAFE_INTEGER`]. Any float-typed value — fractional, integral-valued, or
/// exponent form — is out of contract and rejected, as are negative and
/// out-of-range integers. A string must satisfy the canonical decimal rules (no
/// leading zeros except "0") before it is parsed to u64.
fn deserialize_epoch_push_new_epoch<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct NewEpochVisitor;

    impl<'de> de::Visitor<'de> for NewEpochVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(
                "a non-negative integer number or a canonical decimal string, within 2^53-1",
            )
        }

        fn visit_str<E>(self, value: &str) -> Result<u64, E>
        where
            E: de::Error,
        {
            let decimal = DecimalString::new(value).map_err(de::Error::custom)?;
            let parsed = decimal.parse_u64().map_err(de::Error::custom)?;
            // The string spelling has the same bound as the number: one epoch
            // must never be refused in one spelling and accepted in the other.
            self.visit_u64(parsed)
        }

        fn visit_u64<E>(self, value: u64) -> Result<u64, E>
        where
            E: de::Error,
        {
            if value <= MAX_SAFE_INTEGER {
                Ok(value)
            } else {
                Err(de::Error::custom(format!(
                    "new_epoch number {value} exceeds the maximum safe integer {MAX_SAFE_INTEGER}"
                )))
            }
        }

        fn visit_i64<E>(self, value: i64) -> Result<u64, E>
        where
            E: de::Error,
        {
            if value >= 0 && (value as u64) <= MAX_SAFE_INTEGER {
                Ok(value as u64)
            } else {
                Err(de::Error::custom(format!(
                    "new_epoch number {value} must be a non-negative integer within {MAX_SAFE_INTEGER}"
                )))
            }
        }

        // A float-typed value is out of contract even when it is integral-valued
        // (7.0, 1e2): a producer emitting a float cannot be trusted to have rounded
        // the epoch the same way we would, so reject the whole category outright.
        fn visit_f64<E>(self, value: f64) -> Result<u64, E>
        where
            E: de::Error,
        {
            Err(de::Error::custom(format!(
                "new_epoch must be an integer, got float {value}"
            )))
        }
    }

    deserializer.deserialize_any(NewEpochVisitor)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrySnapshot {
    pub server_seq: DecimalString,
    pub devices: Vec<RegistryRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistryChange {
    Added,
    Removed,
    Updated,
    Online,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryDelta {
    pub server_seq: DecimalString,
    pub device: RegistryRow,
    pub change: RegistryChange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectOffer {
    pub server_seq: DecimalString,
    pub from: String,
    pub candidates: Vec<Candidate>,
    pub offer_nonce: String,
    pub snapshot_hash: String,
    pub issued_at_ms: DecimalString,
    pub expires_at_ms: DecimalString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectAccepted {
    pub server_seq: DecimalString,
    pub from: String,
    pub candidates: Vec<Candidate>,
    pub offer_nonce: String,
    pub issued_at_ms: DecimalString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceJoined {
    pub server_seq: DecimalString,
    pub device: RegistryRow,
    pub issued_at_ms: DecimalString,
    /// Names the enrollment event, minted once per enrollment (rdv-wire.md
    /// section 5.3). It is the acknowledgement key, so a notice without one
    /// could never be acknowledged and is refused at parse.
    pub join_event_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceJoinedReceipt {
    pub server_seq: DecimalString,
    pub join_event_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    pub server_seq: DecimalString,
    pub x25519_pubkey_hex: String,
    pub enrollment_id: String,
    /// The revoke-only tombstone_generation counter.  This is deliberately
    /// distinct from supersession_generation below.
    pub generation: DecimalString,
    /// The sum-derived strict-total lineage watermark.  None preserves the
    /// permanent-tombstone behavior of an old worker.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_u64_decimal"
    )]
    pub supersession_generation: Option<DecimalString>,
    pub issued_at_ms: DecimalString,
}

impl Tombstone {
    fn validate(&self) -> Result<(), MessageError> {
        validate_x25519_pubkey_hex(&self.x25519_pubkey_hex, "tombstone x25519_pubkey_hex")?;
        if let Some(generation) = &self.supersession_generation {
            // Cannot fail on decoded input: `deserialize_optional_u64_decimal`
            // already refused, while decoding, any value that does not fit a
            // u64. Kept as a second check in case that deserializer changes.
            generation.parse_u64()?;
            if self.enrollment_id.is_empty() {
                return Err(MessageError::Validation(
                    "tombstone with supersession_generation must carry enrollment_id".into(),
                ));
            }
        }
        Ok(())
    }
}

/// An X25519 public key in a signed registry row or tombstone must be exactly
/// 64 lowercase hex characters and a usable key. Devices store and compare
/// these keys as text, so an uppercase spelling of a real key would name the
/// peer without ever matching its stored lowercase form, and a small-order
/// point can never be a legitimate peer key.
fn validate_x25519_pubkey_hex(raw: &str, field: &str) -> Result<(), MessageError> {
    if raw.len() != KEY_LEN * 2 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(MessageError::Validation(format!(
            "{field} must be exactly {} lowercase hex characters",
            KEY_LEN * 2
        )));
    }
    PublicKey::from_hex(raw).map_err(|error| {
        MessageError::Validation(format!("{field} is not a usable X25519 key: {error}"))
    })?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResyncRequired {
    pub server_seq: DecimalString,
}

impl RawSignedEnvelope {
    pub fn verify(
        self,
        pinned: &AccountSigningKeyPin,
    ) -> Result<SignedEnvelope, EnvelopeVerificationError> {
        verify_payload_signature(pinned, &self.key_id, &self.payload, &self.sig_hex)?;
        let payload =
            parse_signed_payload_value(self.payload).map_err(EnvelopeVerificationError::Message)?;
        Ok(SignedEnvelope {
            key_id: pinned.key_id.clone(),
            payload,
            sig_hex: self.sig_hex,
        })
    }
}

impl SignedEnvelope {
    pub fn sign(
        payload: SignedPayload,
        account_key: &AccountSigningKeyPair,
    ) -> Result<Self, MessageError> {
        payload.validate()?;
        let payload_value = serde_json::to_value(&payload)
            .map_err(|e| MessageError::Serde(format!("serialize signed payload: {e}")))?;
        let sig_hex = account_key.sign_value(&payload_value)?;
        Ok(Self {
            key_id: account_key.key_id.clone(),
            payload,
            sig_hex,
        })
    }

    pub fn to_raw(&self) -> Result<RawSignedEnvelope, MessageError> {
        Ok(RawSignedEnvelope {
            key_id: self.key_id.clone(),
            payload: serde_json::to_value(&self.payload)
                .map_err(|e| MessageError::Serde(format!("serialize signed payload: {e}")))?,
            sig_hex: self.sig_hex.clone(),
        })
    }
}

impl SignedPayload {
    fn validate(&self) -> Result<(), MessageError> {
        match self {
            Self::RegistrySnapshot(snapshot) => {
                if snapshot.devices.len() > MAX_REGISTRY_DEVICES {
                    return Err(MessageError::Validation(format!(
                        "registry_snapshot allows at most {MAX_REGISTRY_DEVICES} devices"
                    )));
                }
                for device in &snapshot.devices {
                    device.validate()?;
                }
            }
            Self::RegistryDelta(delta) => delta.device.validate()?,
            Self::ConnectOffer(offer) => validate_candidates(&offer.candidates)?,
            Self::ConnectAccepted(accepted) => validate_candidates(&accepted.candidates)?,
            Self::DeviceJoined(joined) => joined.device.validate()?,
            Self::DeviceJoinedReceipt(_) | Self::ResyncRequired(_) => {}
            Self::DeviceApprovalPending(n) => n.validate()?,
            Self::DeviceApprovalResolved(n) => n.validate()?,
            Self::ComputerAdded(n) => n.validate()?,
            Self::DeviceRemovalPending(n) => n.validate()?,
            Self::DeviceRemovalResolved(n) => n.validate()?,
            Self::DeviceMergePending(n) => n.validate()?,
            Self::DeviceMergeResolved(n) => n.validate()?,
            Self::AccountDeletionPending(n) => n.validate()?,
            Self::AccountDeletionResolved(n) => n.validate()?,
            Self::Tombstone(tombstone) => tombstone.validate()?,
            Self::EpochPush(push) => {
                if push.jws.is_empty() {
                    return Err(MessageError::Validation(
                        "epoch_push jws must be non-empty".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

pub fn parse_enroll_challenge_request(
    bytes: &[u8],
) -> Result<EnrollChallengeRequest, MessageError> {
    parse_object(bytes)
}

pub fn parse_challenge_body(bytes: &[u8]) -> Result<ChallengeBody, MessageError> {
    parse_object(bytes)
}

pub fn parse_enroll_request(bytes: &[u8]) -> Result<EnrollRequest, MessageError> {
    parse_object(bytes)
}

pub fn parse_enrollment_response(bytes: &[u8]) -> Result<EnrollmentResponse, MessageError> {
    parse_object(bytes)
}

pub fn parse_client_message(bytes: &[u8]) -> Result<ClientMessage, MessageError> {
    let message: ClientMessage = parse_object(bytes)?;
    message.validate()?;
    Ok(message)
}

pub fn parse_server_message(bytes: &[u8]) -> Result<ServerMessage, MessageError> {
    let message: ServerMessage = parse_object(bytes)?;
    message.validate()?;
    Ok(message)
}

pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, MessageError> {
    let value = serde_json::to_value(value)
        .map_err(|e| MessageError::Serde(format!("serialize rdv json: {e}")))?;
    Ok(json::canonical_string(&value)?)
}

pub fn canonical_payload_digest(payload: &Value) -> Result<[u8; 32], MessageError> {
    let canonical = json::canonical_bytes(payload)?;
    Ok(Sha256::digest(&canonical).into())
}

pub fn verify_payload_signature(
    pinned: &AccountSigningKeyPin,
    key_id: &str,
    payload: &Value,
    sig_hex: &str,
) -> Result<(), EnvelopeVerificationError> {
    if key_id != pinned.key_id {
        return Err(EnvelopeVerificationError::AccountKeyMismatch {
            expected_key_id: pinned.key_id.clone(),
            actual_key_id: key_id.to_string(),
        });
    }
    let verifying_key = pinned.verifying_key()?;
    let digest = canonical_payload_digest(payload).map_err(EnvelopeVerificationError::Message)?;
    let sig_bytes =
        decode_hex_vec(sig_hex, "sig_hex").map_err(EnvelopeVerificationError::Message)?;
    let signature = Signature::from_slice(&sig_bytes).map_err(|e| {
        EnvelopeVerificationError::Message(MessageError::Crypto(format!(
            "invalid signature bytes: {e}"
        )))
    })?;
    // Strict verification also refuses a signature whose `R` is a
    // small-order point. A signer following RFC 8032 never produces one, so
    // this refuses nothing the rendezvous worker's signer emits; the
    // cross-language vectors in `test-vectors/rdv-wire/` verify under it.
    verifying_key
        .verify_strict(&digest, &signature)
        .map_err(|_| EnvelopeVerificationError::BadSignature)
}

impl ClientMessage {
    fn validate(&self) -> Result<(), MessageError> {
        match self {
            Self::Hello(message) => {
                if message.seq.as_str() != "1" {
                    return Err(MessageError::Validation(
                        "hello seq must be the decimal string '1'".into(),
                    ));
                }
            }
            Self::RelayHello(_) => {}
            Self::CandidateUpdate(update) => {
                if update.lan_candidates.len() > MAX_LAN_CANDIDATES {
                    return Err(MessageError::Validation(format!(
                        "candidate_update allows at most {MAX_LAN_CANDIDATES} lan_candidates"
                    )));
                }
                if update.public_candidates.len() > MAX_PUBLIC_CANDIDATES {
                    return Err(MessageError::Validation(format!(
                        "candidate_update allows at most {MAX_PUBLIC_CANDIDATES} public_candidates"
                    )));
                }
                for candidate in &update.lan_candidates {
                    candidate.validate()?;
                }
                for candidate in &update.public_candidates {
                    candidate.validate()?;
                }
            }
            Self::ConnectAccept(accept) => validate_candidates(&accept.candidates)?,
            Self::DeviceApprovalAck(ack) => ack.validate()?,
            Self::ComputerAddedAck(ack) => ack.validate()?,
            Self::DeviceRemovalAck(ack) => ack.validate()?,
            Self::DeviceMergeAck(ack) => ack.validate()?,
            Self::AccountDeletionAck(ack) => ack.validate()?,
            Self::ConnectRequest(_)
            | Self::RelayOpen(_)
            | Self::TombstoneAck(_)
            | Self::DeviceJoinedAck(_) => {}
        }
        Ok(())
    }
}

impl ServerMessage {
    fn validate(&self) -> Result<(), MessageError> {
        match self {
            Self::HelloChallenge(_)
            | Self::RelayChallenge(_)
            | Self::RelayGrant(_)
            | Self::RelayReady(_)
            | Self::Refusal(_) => Ok(()),
            // The signed payload remains raw until its signature has been verified.
            // Its typed schema is decoded and validated exactly once afterward.
            Self::Signed(_) => Ok(()),
        }
    }
}

/// Decode and validate a signed payload after its raw envelope is authenticated.
pub fn parse_signed_payload_value(value: Value) -> Result<SignedPayload, MessageError> {
    validate_registry_capability_shapes(&value)?;
    let payload: SignedPayload = serde_json::from_value(value)
        .map_err(|e| MessageError::Serde(format!("decode signed payload: {e}")))?;
    payload.validate()?;
    Ok(payload)
}

/// Decode a signed payload while isolating an oversized registry row from the
/// rest of an otherwise valid snapshot. Cardinality is the only row error that
/// is tolerated: candidate shapes and all other row fields remain fail-closed.
/// The returned rows are for the control client to name in its warning.
pub fn parse_signed_payload_value_tolerating_oversized_snapshot_rows(
    value: Value,
) -> Result<(SignedPayload, Vec<RegistryRow>), MessageError> {
    validate_registry_capability_shapes(&value)?;
    if value.get("type").and_then(Value::as_str) == Some("registry_snapshot")
        && value
            .get("devices")
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.len() > MAX_REGISTRY_DEVICES)
    {
        return Err(MessageError::Validation(format!(
            "registry_snapshot allows at most {MAX_REGISTRY_DEVICES} devices"
        )));
    }
    let payload: SignedPayload = serde_json::from_value(value)
        .map_err(|e| MessageError::Serde(format!("decode signed payload: {e}")))?;
    let SignedPayload::RegistrySnapshot(mut snapshot) = payload else {
        payload.validate()?;
        return Ok((payload, Vec::new()));
    };

    let mut kept = Vec::with_capacity(snapshot.devices.len());
    let mut dropped = Vec::new();
    for row in snapshot.devices {
        // Validate every non-cardinality property before considering a row for
        // dropping. An oversized row with a malformed address or lineage must
        // still reject the whole signed payload.
        for candidate in &row.candidates {
            candidate.validate()?;
        }
        row.validate_structure()?;
        if row.candidate_cap_exceeded() {
            dropped.push(row);
        } else {
            kept.push(row);
        }
    }
    // Each kept row has now passed everything `RegistryRow::validate` checks
    // (structure, every candidate, and the candidate cap), and the device
    // count was refused above, before decoding. So the snapshot is not
    // re-validated as a whole, which would parse every address a second time.
    snapshot.devices = kept;
    Ok((SignedPayload::RegistrySnapshot(snapshot), dropped))
}

// Check the raw field before serde so malformed list shapes use the same typed
// validation refusal as malformed tokens. Signature verification precedes this.
fn validate_registry_capability_shapes(value: &Value) -> Result<(), MessageError> {
    let validate_row = |row: &Value| {
        if let Some(capabilities) = row.get("capabilities") {
            if !capabilities
                .as_array()
                .is_some_and(|tokens| tokens.iter().all(Value::is_string))
            {
                return Err(MessageError::Validation(
                    "registry row capabilities must be an array of strings".into(),
                ));
            }
        }
        Ok(())
    };
    match value.get("type").and_then(Value::as_str) {
        Some("registry_snapshot") => {
            if let Some(rows) = value.get("devices").and_then(Value::as_array) {
                for row in rows {
                    validate_row(row)?;
                }
            }
        }
        Some("registry_delta" | "device_joined") => {
            if let Some(row) = value.get("device") {
                validate_row(row)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Validate a capabilities list in a registry row or capabilities update (rdv-wire §5.2).
pub fn validate_capabilities(capabilities: &[String]) -> Result<(), MessageError> {
    if capabilities.len() > MAX_REGISTRY_CAPABILITIES {
        return Err(MessageError::Validation(format!(
            "registry row capabilities allows at most {MAX_REGISTRY_CAPABILITIES} tokens"
        )));
    }
    for token in capabilities {
        if !(1..=32).contains(&token.len())
            || !token.as_bytes()[0].is_ascii_lowercase()
            || !token
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(MessageError::Validation(
                "registry row capability token must match ^[a-z][a-z0-9-]{0,31}$".into(),
            ));
        }
    }
    if capabilities.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(MessageError::Validation(
            "registry row capabilities must be sorted and unique".into(),
        ));
    }
    Ok(())
}

fn deserialize_optional_u64_decimal<'de, D>(
    deserializer: D,
) -> Result<Option<DecimalString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Value::deserialize(deserializer)? {
        Value::String(raw) => {
            let value = DecimalString::new(raw).map_err(de::Error::custom)?;
            value
                .parse_u64()
                .map_err(de::Error::custom)
                .map(|_| Some(value))
        }
        other => Err(de::Error::custom(format!(
            "supersession_generation must be a decimal string, got {other}"
        ))),
    }
}

fn parse_object<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, MessageError> {
    let value = json::parse(bytes)?;
    serde_json::from_value(value).map_err(|e| MessageError::Serde(format!("decode rdv json: {e}")))
}

fn candidate_counts_exceed_caps(candidates: &[Candidate]) -> bool {
    let (mut lan, mut public, mut relay) = (0, 0, 0);
    for candidate in candidates {
        match candidate.kind {
            CandidateKind::Lan => lan += 1,
            CandidateKind::Public => public += 1,
            CandidateKind::Relay => relay += 1,
        }
    }
    lan > MAX_LAN_CANDIDATES || public > MAX_PUBLIC_CANDIDATES || relay > MAX_RELAY_CANDIDATES
}

fn validate_candidates(candidates: &[Candidate]) -> Result<(), MessageError> {
    if candidate_counts_exceed_caps(candidates) {
        return Err(MessageError::Validation(format!(
            "candidate list allows at most {MAX_LAN_CANDIDATES} lan, {MAX_PUBLIC_CANDIDATES} public, and {MAX_RELAY_CANDIDATES} relay candidates"
        )));
    }
    for candidate in candidates {
        candidate.validate()?;
    }
    Ok(())
}

fn parse_socket_addr(addr: &str) -> Result<SocketAddr, MessageError> {
    SocketAddr::from_str(addr)
        .map_err(|e| MessageError::Validation(format!("invalid socket address '{addr}': {e}")))
}

fn decode_hex<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], MessageError> {
    let bytes = decode_hex_vec(raw, field)?;
    bytes.try_into().map_err(|_| {
        MessageError::Validation(format!("field '{field}' must decode to exactly {N} bytes"))
    })
}

fn decode_hex_vec(raw: &str, field: &str) -> Result<Vec<u8>, MessageError> {
    hex::decode(raw)
        .map_err(|_| MessageError::Validation(format!("field '{field}' is not valid hex")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopProof {
    pub canonical_context: String,
    pub context_hash_hex: String,
    pub ed25519_sig_hex: String,
    pub x25519_proof_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnrollPopContext {
    pub domain: String,
    pub account_id: String,
    pub challenge_id: String,
    pub nonce: String,
    pub server_eph_x25519_pubkey: String,
    pub x25519_pubkey_hex: String,
    pub ed25519_pubkey_hex: String,
    pub device_name: String,
    pub platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_seal_pubkey_hex: Option<String>,
    /// Present exactly when the device sent `capabilities` on the challenge
    /// (rdv-wire §2.3). The server builds its copy of this context from the
    /// stored challenge, so a client that sends the member but leaves it out
    /// here signs different bytes and every enrollment is refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HelloPopContext {
    pub domain: String,
    pub account_id: String,
    pub token_id: String,
    pub token_version: String,
    pub challenge_id: String,
    pub nonce: String,
    pub server_eph_x25519_pubkey: String,
    pub x25519_pubkey_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelayPopContext {
    pub domain: String,
    pub account_id: String,
    pub pipe_id: String,
    pub side: PipeSide,
    pub pipe_token_hash: String,
    pub challenge_id: String,
    pub nonce: String,
    pub server_eph_x25519_pubkey: String,
    pub x25519_pubkey_hex: String,
}

impl EnrollPopContext {
    /// Bind both provider public keys to the server's enrollment challenge.
    pub fn new(
        identity: &dyn IdentityProvider,
        signer: &dyn CloudSigner,
        account_id: impl Into<String>,
        challenge: &ChallengeBody,
        device_name: impl Into<String>,
        platform: impl Into<String>,
        push_seal_pubkey_hex: Option<String>,
    ) -> Result<Self, MessageError> {
        Ok(Self {
            domain: "rdv-v1/enroll".into(),
            account_id: account_id.into(),
            challenge_id: challenge.challenge_id.clone(),
            nonce: challenge.nonce.clone(),
            server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey.clone(),
            x25519_pubkey_hex: identity.public_key().to_hex(),
            ed25519_pubkey_hex: hex::encode(signer.public_key().map_err(MessageError::Provider)?),
            device_name: device_name.into(),
            platform: platform.into(),
            push_seal_pubkey_hex,
            capabilities: None,
        })
    }

    /// Binds the capabilities the device sent on the challenge. Pass the value
    /// from the request this client built, never one echoed back by the server.
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Self {
        self.capabilities = Some(capabilities);
        self
    }
}

impl HelloPopContext {
    /// Bind the device public key and credential version to a control challenge.
    pub fn new(
        identity: &dyn IdentityProvider,
        account_id: impl Into<String>,
        token_id: impl Into<String>,
        token_version: impl Into<String>,
        challenge: &ChallengeBody,
    ) -> Self {
        Self {
            domain: "rdv-v1/hello".into(),
            account_id: account_id.into(),
            token_id: token_id.into(),
            token_version: token_version.into(),
            challenge_id: challenge.challenge_id.clone(),
            nonce: challenge.nonce.clone(),
            server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey.clone(),
            x25519_pubkey_hex: identity.public_key().to_hex(),
        }
    }
}

impl RelayPopContext {
    /// Bind the device public key and pipe grant to a relay challenge.
    pub fn new(
        identity: &dyn IdentityProvider,
        account_id: impl Into<String>,
        pipe_id: impl Into<String>,
        side: PipeSide,
        pipe_token: &[u8],
        challenge: &ChallengeBody,
    ) -> Self {
        Self {
            domain: "rdv-v1/relay".into(),
            account_id: account_id.into(),
            pipe_id: pipe_id.into(),
            side,
            pipe_token_hash: hex::encode(Sha256::digest(pipe_token)),
            challenge_id: challenge.challenge_id.clone(),
            nonce: challenge.nonce.clone(),
            server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey.clone(),
            x25519_pubkey_hex: identity.public_key().to_hex(),
        }
    }
}

/// Prove possession of the keys named in the enrollment context.
pub fn prove_enroll_context(
    identity: &dyn IdentityProvider,
    signer: &dyn CloudSigner,
    context: &EnrollPopContext,
) -> Result<PopProof, MessageError> {
    prove_context(identity, signer, context, &context.server_eph_x25519_pubkey)
}

/// Prove possession of the device keys for a control hello.
pub fn prove_hello_context(
    identity: &dyn IdentityProvider,
    signer: &dyn CloudSigner,
    context: &HelloPopContext,
) -> Result<PopProof, MessageError> {
    prove_context(identity, signer, context, &context.server_eph_x25519_pubkey)
}

/// Prove possession of the device keys for a relay pipe hello.
pub fn prove_relay_context(
    identity: &dyn IdentityProvider,
    signer: &dyn CloudSigner,
    context: &RelayPopContext,
) -> Result<PopProof, MessageError> {
    prove_context(identity, signer, context, &context.server_eph_x25519_pubkey)
}

/// The Connected Devices proofs for a computer pair line (device approval r4 §5): Ed25519 over
/// the raw line bytes, and the rdv X25519 proof with SHA-256 of the line as its message.
///
/// The caller builds both lines from structured fields with `device_approval::PairProof`, so
/// Connected Devices never signs bytes another program supplied.
pub fn prove_pair_lines(
    identity: &dyn IdentityProvider,
    signer: &dyn CloudSigner,
    ed25519_line: &[u8],
    x25519_line: &[u8],
    server_eph_x25519_pubkey_hex: &str,
) -> Result<PairDeviceProofs, MessageError> {
    let signature = signer.sign(ed25519_line).map_err(MessageError::Provider)?;
    let proof = pop_mac(
        identity,
        server_eph_x25519_pubkey_hex,
        &Sha256::digest(x25519_line),
    )?;
    Ok(PairDeviceProofs {
        device_ed25519_sig_hex: hex::encode(signature),
        device_x25519_proof_hex: hex::encode(proof),
    })
}

/// Connected Devices' two proofs for `POST /v1/device/pair`, named as that body names them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairDeviceProofs {
    pub device_ed25519_sig_hex: String,
    pub device_x25519_proof_hex: String,
}

fn prove_context<T: Serialize>(
    identity: &dyn IdentityProvider,
    signer: &dyn CloudSigner,
    context: &T,
    server_eph_x25519_pubkey_hex: &str,
) -> Result<PopProof, MessageError> {
    let canonical_context = canonical_json(context)?;
    let context_hash = Sha256::digest(canonical_context.as_bytes());
    let context_hash_hex = hex::encode(context_hash);
    let signature = signer.sign(&context_hash).map_err(MessageError::Provider)?;
    let proof = pop_mac(identity, server_eph_x25519_pubkey_hex, &context_hash)?;
    Ok(PopProof {
        canonical_context,
        context_hash_hex,
        ed25519_sig_hex: hex::encode(signature),
        x25519_proof_hex: hex::encode(proof),
    })
}

/// The rdv X25519 possession proof: HMAC-SHA256 keyed by SHA-256(domain ‖ X25519 shared
/// secret with the server's ephemeral key), over `message_hash`.
fn pop_mac(
    identity: &dyn IdentityProvider,
    server_eph_x25519_pubkey_hex: &str,
    message_hash: &[u8],
) -> Result<[u8; 32], MessageError> {
    let peer = decode_hex::<KEY_LEN>(server_eph_x25519_pubkey_hex, "server_eph_x25519_pubkey")?;
    // Refuse small-order input before invoking a provider, even one that would
    // return a nonzero secret for it.
    let peer = PublicKey::try_from_bytes(peer).map_err(MessageError::Identity)?;
    let shared = identity.dh(peer).map_err(MessageError::Provider)?;
    reject_zero_secret(shared.as_bytes()).map_err(MessageError::Provider)?;
    let mut key_hash = Sha256::new();
    key_hash.update(POP_HMAC_DOMAIN);
    key_hash.update(shared.as_bytes());
    drop(shared);
    let mut pop_key = key_hash.finalize();
    let mac = HmacSha256::new_from_slice(&pop_key);
    pop_key[..].zeroize();
    let mut mac = mac.map_err(|e| MessageError::Crypto(format!("invalid pop HMAC key: {e}")))?;
    mac.update(message_hash);
    Ok(mac.finalize().into_bytes().into())
}

#[cfg(test)]
mod small_order_tests;

#[cfg(test)]
pub(crate) mod signature_strictness_tests;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeToken {
    pub pipe_id: String,
    pub side: PipeSide,
    pub device_x25519_pubkey: PublicKey,
    pub token_version: u64,
    pub exp_ms: u64,
    pub nonce: [u8; 16],
}

impl PipeToken {
    pub fn encode(&self, relay_key: &[u8]) -> Result<String, PipeTokenError> {
        let mut body = Vec::with_capacity(PIPE_TOKEN_BODY_LEN);
        body.push(PIPE_TOKEN_LAYOUT_VERSION);
        if self.pipe_id.len() != 26 || !self.pipe_id.is_ascii() {
            return Err(PipeTokenError::Malformed(
                "pipe_id must be 26 ASCII bytes".into(),
            ));
        }
        body.extend_from_slice(self.pipe_id.as_bytes());
        body.push(self.side.as_u8());
        body.extend_from_slice(self.device_x25519_pubkey.as_bytes());
        body.extend_from_slice(&self.token_version.to_be_bytes());
        body.extend_from_slice(&self.exp_ms.to_be_bytes());
        body.extend_from_slice(&self.nonce);
        let mac = pipe_token_mac(relay_key, &body)?;
        body.extend_from_slice(&mac);
        Ok(URL_SAFE_NO_PAD.encode(body))
    }

    pub fn decode(token: &str, relay_key: &[u8]) -> Result<Self, PipeTokenError> {
        let raw = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|e| PipeTokenError::Malformed(format!("base64url decode failed: {e}")))?;
        if raw.len() != PIPE_TOKEN_TOTAL_LEN {
            return Err(PipeTokenError::Truncated);
        }
        let (body, mac) = raw.split_at(PIPE_TOKEN_BODY_LEN);
        let mut verifier =
            <Hmac<Sha256> as Mac>::new_from_slice(relay_key).map_err(|_| PipeTokenError::BadMac)?;
        verifier.update(PIPE_TOKEN_DOMAIN);
        verifier.update(body);
        verifier
            .verify_slice(mac)
            .map_err(|_| PipeTokenError::BadMac)?;
        if body[0] != PIPE_TOKEN_LAYOUT_VERSION {
            return Err(PipeTokenError::UnknownVersion(body[0]));
        }
        let pipe_id = std::str::from_utf8(&body[1..27])
            .map_err(|e| PipeTokenError::Malformed(e.to_string()))?
            .to_string();
        let side = PipeSide::from_u8(body[27])?;
        let device_x25519_pubkey =
            PublicKey::try_from_bytes(body[28..60].try_into().expect("slice width")).map_err(
                |_| PipeTokenError::Malformed("device_x25519_pubkey is a small-order point".into()),
            )?;
        let token_version = u64::from_be_bytes(body[60..68].try_into().expect("slice width"));
        let exp_ms = u64::from_be_bytes(body[68..76].try_into().expect("slice width"));
        let nonce = body[76..92].try_into().expect("slice width");
        Ok(Self {
            pipe_id,
            side,
            device_x25519_pubkey,
            token_version,
            exp_ms,
            nonce,
        })
    }

    pub fn verify_for(
        token: &str,
        relay_key: &[u8],
        expected_device: PublicKey,
        expected_side: PipeSide,
        now_ms: u64,
    ) -> Result<Self, PipeTokenError> {
        let decoded = Self::decode(token, relay_key)?;
        if decoded.device_x25519_pubkey != expected_device {
            return Err(PipeTokenError::WrongDevice);
        }
        if decoded.side != expected_side {
            return Err(PipeTokenError::WrongSide);
        }
        if decoded.exp_ms < now_ms {
            return Err(PipeTokenError::Expired);
        }
        Ok(decoded)
    }

    pub fn nonce_hex(&self) -> String {
        hex::encode(self.nonce)
    }
}

fn pipe_token_mac(relay_key: &[u8], body: &[u8]) -> Result<[u8; 32], PipeTokenError> {
    let mut mac = HmacSha256::new_from_slice(relay_key)
        .map_err(|e| PipeTokenError::Malformed(format!("invalid relay key: {e}")))?;
    mac.update(PIPE_TOKEN_DOMAIN);
    mac.update(body);
    Ok(mac.finalize().into_bytes().into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeTokenError {
    Malformed(String),
    Truncated,
    UnknownVersion(u8),
    BadMac,
    WrongDevice,
    WrongSide,
    Expired,
}

impl fmt::Display for PipeTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(msg) => write!(f, "malformed pipe token: {msg}"),
            Self::Truncated => write!(f, "truncated pipe token"),
            Self::UnknownVersion(version) => {
                write!(f, "unknown pipe token version 0x{version:02x}")
            }
            Self::BadMac => write!(f, "pipe token MAC verification failed"),
            Self::WrongDevice => write!(f, "pipe token names a different device"),
            Self::WrongSide => write!(f, "pipe token names the wrong pipe side"),
            Self::Expired => write!(f, "pipe token has expired"),
        }
    }
}

impl Error for PipeTokenError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageError {
    Json(json::JsonError),
    Serde(String),
    Validation(String),
    Identity(crate::identity::IdentityError),
    /// A local provider did not supply a key or complete a proof operation.
    Provider(ProviderError),
    Crypto(String),
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(f, "rdv json: {error}"),
            Self::Serde(error) => write!(f, "rdv shape: {error}"),
            Self::Validation(error) => write!(f, "rdv validation: {error}"),
            Self::Identity(error) => write!(f, "rdv identity: {error}"),
            Self::Provider(error) => write!(f, "rdv key provider: {error}"),
            Self::Crypto(error) => write!(f, "rdv crypto: {error}"),
        }
    }
}

impl Error for MessageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Provider(error) => Some(error),
            _ => None,
        }
    }
}

impl From<json::JsonError> for MessageError {
    fn from(value: json::JsonError) -> Self {
        Self::Json(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeVerificationError {
    AccountKeyMismatch {
        expected_key_id: String,
        actual_key_id: String,
    },
    BadSignature,
    Message(MessageError),
}

impl fmt::Display for EnvelopeVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccountKeyMismatch {
                expected_key_id,
                actual_key_id,
            } => write!(
                f,
                "account_key_mismatch: expected key_id '{expected_key_id}', got '{actual_key_id}'"
            ),
            Self::BadSignature => write!(f, "signed payload signature verification failed"),
            Self::Message(error) => write!(f, "signed payload parse failed: {error}"),
        }
    }
}

impl Error for EnvelopeVerificationError {}

#[cfg(test)]
mod tests {
    use super::*;

    mod key_hex {
        include!("message_key_hex_tests.rs");
    }

    fn registry_row(candidates: Vec<Candidate>) -> RegistryRow {
        RegistryRow {
            x25519_pubkey_hex: "11".repeat(32),
            ed25519_pubkey_hex: "22".repeat(32),
            name: "device".to_string(),
            platform: "test".to_string(),
            capabilities: Vec::new(),
            candidates,
            last_seen_ms: DecimalString::from(1),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: String::new(),
            supersession_generation: None,
        }
    }

    struct CapabilityCase {
        name: &'static str,
        capabilities: Option<Value>,
        /// Replaces the fixture row's `ed25519_pubkey_hex` when set.
        ed25519_pubkey_hex: Option<String>,
        validation_message: Option<&'static str>,
    }

    /// Row cases published from v1.1 of the registry vectors on: the row's
    /// Ed25519 key spelling. The fixture key `22..22` stays accepted, since
    /// only the spelling is checked.
    fn row_key_cases() -> Vec<CapabilityCase> {
        let spelling =
            "registry row ed25519_pubkey_hex must be exactly 64 lowercase hex characters";
        [
            ("ed25519-uppercase", "AB".repeat(32), Some(spelling)),
            ("ed25519-62-characters", "22".repeat(31), Some(spelling)),
            (
                "ed25519-non-hex",
                format!("g{}", "2".repeat(63)),
                Some(spelling),
            ),
        ]
        .into_iter()
        .map(|(name, key, validation_message)| CapabilityCase {
            name,
            capabilities: None,
            ed25519_pubkey_hex: Some(key),
            validation_message,
        })
        .collect()
    }

    fn capability_cases() -> Vec<CapabilityCase> {
        let charset = "registry row capability token must match ^[a-z][a-z0-9-]{0,31}$";
        let order = "registry row capabilities must be sorted and unique";
        let shape = "registry row capabilities must be an array of strings";
        [
            ("absent", None, None),
            ("empty-list", Some(serde_json::json!([])), None),
            ("fed-serve", Some(serde_json::json!(["fed-serve"])), None),
            (
                "eight-valid-tokens",
                Some(serde_json::json!([
                    "a",
                    "a-",
                    "a0",
                    "b",
                    "c",
                    "d",
                    "fed-serve",
                    "z".repeat(32)
                ])),
                None,
            ),
            (
                "unknown-well-formed",
                Some(serde_json::json!(["future-route-v2"])),
                None,
            ),
            (
                "unsorted",
                Some(serde_json::json!(["z", "fed-serve"])),
                Some(order),
            ),
            (
                "duplicate",
                Some(serde_json::json!(["fed-serve", "fed-serve"])),
                Some(order),
            ),
            (
                "nine-tokens",
                Some(serde_json::json!([
                    "a", "b", "c", "d", "e", "f", "g", "h", "i"
                ])),
                Some("registry row capabilities allows at most 8 tokens"),
            ),
            (
                "uppercase",
                Some(serde_json::json!(["Fed-serve"])),
                Some(charset),
            ),
            (
                "bad-charset",
                Some(serde_json::json!(["fed_serve"])),
                Some(charset),
            ),
            (
                "bad-first-character",
                Some(serde_json::json!(["0fed"])),
                Some(charset),
            ),
            (
                "thirty-three-characters",
                Some(serde_json::json!(["a".repeat(33)])),
                Some(charset),
            ),
            ("empty-token", Some(serde_json::json!([""])), Some(charset)),
            (
                "non-array",
                Some(serde_json::json!("fed-serve")),
                Some(shape),
            ),
            ("null", Some(Value::Null), Some(shape)),
            (
                "non-string-token",
                Some(serde_json::json!([true])),
                Some(shape),
            ),
        ]
        .into_iter()
        .map(|(name, capabilities, validation_message)| CapabilityCase {
            name,
            capabilities,
            ed25519_pubkey_hex: None,
            validation_message,
        })
        .collect()
    }

    fn capability_payload(case: &CapabilityCase, kind: &str) -> Value {
        let mut row = serde_json::to_value(registry_row(Vec::new())).unwrap();
        if let Some(capabilities) = &case.capabilities {
            row["capabilities"] = capabilities.clone();
        }
        if let Some(key) = &case.ed25519_pubkey_hex {
            row["ed25519_pubkey_hex"] = Value::String(key.clone());
        }
        match kind {
            "registry_snapshot" => serde_json::json!({
                "type": kind, "server_seq": "1", "devices": [row]
            }),
            "registry_delta" => serde_json::json!({
                "type": kind, "server_seq": "1", "change": "updated", "device": row
            }),
            "device_joined" => serde_json::json!({
                "type": kind, "server_seq": "1", "issued_at_ms": "1", "device": row,
                "join_event_id": "01J4K9M3T2D0RZ1P1A9P7D6V5Q"
            }),
            _ => unreachable!(),
        }
    }

    fn check_capability_result(
        case: &CapabilityCase,
        result: Result<SignedPayload, MessageError>,
    ) -> Option<String> {
        if let Some(expected) = case.validation_message {
            match result {
                Err(MessageError::Validation(message)) => {
                    assert_eq!(message, expected, "{}: wrong validation message", case.name);
                    Some(message)
                }
                other => panic!(
                    "{}: expected Validation({expected}), got {other:?}",
                    case.name
                ),
            }
        } else {
            let payload = result.unwrap_or_else(|error| {
                panic!(
                    "{}: well-formed capabilities must be accepted: {error}",
                    case.name
                )
            });
            let row = match payload {
                SignedPayload::RegistrySnapshot(snapshot) => {
                    snapshot.devices.into_iter().next().unwrap()
                }
                SignedPayload::RegistryDelta(delta) => delta.device,
                SignedPayload::DeviceJoined(joined) => joined.device,
                _ => unreachable!(),
            };
            let expected: Vec<String> = case
                .capabilities
                .clone()
                .map(|value| serde_json::from_value(value).unwrap())
                .unwrap_or_default();
            assert_eq!(
                row.capabilities, expected,
                "{}: decoded capabilities",
                case.name
            );
            None
        }
    }

    fn check_capability_case(name: &str) {
        let case = capability_cases()
            .into_iter()
            .find(|case| case.name == name)
            .unwrap();
        check_capability_result(
            &case,
            parse_signed_payload_value(capability_payload(&case, "registry_snapshot")),
        );
    }

    #[test]
    fn registry_capabilities_reject_unsorted() {
        check_capability_case("unsorted");
    }

    #[test]
    fn registry_capabilities_reject_nine_tokens() {
        check_capability_case("nine-tokens");
    }

    #[test]
    fn registry_capabilities_reject_bad_charset() {
        check_capability_case("bad-charset");
    }

    #[test]
    fn registry_capabilities_accept_unknown_well_formed() {
        check_capability_case("unknown-well-formed");
    }

    #[test]
    fn validate_capabilities_matches_registry_rules() {
        for case in capability_cases() {
            let Some(capabilities) = case
                .capabilities
                .and_then(|value| serde_json::from_value::<Vec<String>>(value).ok())
            else {
                continue;
            };
            let expected = case.validation_message.map_or(Ok(()), |message| {
                Err(MessageError::Validation(message.into()))
            });
            assert_eq!(
                validate_capabilities(&capabilities),
                expected,
                "{}",
                case.name
            );
        }
    }

    /// One generated vector line per case, after checking each case through
    /// every signed payload kind and both snapshot parsers.
    fn generated_registry_vectors(cases: &[CapabilityCase]) -> String {
        let mut generated = String::new();
        for case in cases {
            let payload = capability_payload(case, "registry_snapshot");
            let raw = canonical_json(&payload).unwrap();
            let message = check_capability_result(
                case,
                parse_signed_payload_value(json::parse(raw.as_bytes()).unwrap()),
            );
            generated.push_str(
                &serde_json::to_string(&serde_json::json!({
                    "name": case.name,
                    "raw": raw,
                    "outcome": if message.is_some() { "refuse" } else { "accept" },
                    "validation_message": message,
                }))
                .unwrap(),
            );
            generated.push('\n');
            for kind in ["registry_snapshot", "registry_delta", "device_joined"] {
                let value = capability_payload(case, kind);
                check_capability_result(case, parse_signed_payload_value(value.clone()));
                check_capability_result(
                    case,
                    parse_signed_payload_value_tolerating_oversized_snapshot_rows(value).map(
                        |(payload, dropped)| {
                            assert!(dropped.is_empty());
                            payload
                        },
                    ),
                );
            }
        }
        generated
    }

    /// v1.0 is published and only compared. v1.1 repeats its cases and adds
    /// the row key cases; the update variable writes v1.1 only.
    #[test]
    fn registry_capabilities_generated_vectors_match() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/rdv-wire");
        let v1_0 = generated_registry_vectors(&capability_cases());
        assert_eq!(
            std::fs::read_to_string(dir.join("registry-capabilities.jsonl")).unwrap(),
            v1_0
        );
        let mut cases = capability_cases();
        cases.extend(row_key_cases());
        let v1_1 = generated_registry_vectors(&cases);
        let path = dir.join("registry-capabilities-v1.1.jsonl");
        if std::env::var_os("UPDATE_REGISTRY_CAPABILITIES_VECTORS").is_some() {
            std::fs::write(&path, &v1_1).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap(), v1_1);
    }

    #[test]
    fn registry_capabilities_verify_before_defaulting_or_omitting_empty() {
        let key = AccountSigningKeyPair::from_seed("test-key", [0x33; 32]);
        for case in capability_cases()
            .into_iter()
            .filter(|case| case.validation_message.is_none())
        {
            let payload = capability_payload(&case, "registry_snapshot");
            let envelope = RawSignedEnvelope {
                sig_hex: key.sign_value(&payload).unwrap(),
                key_id: key.key_id().to_string(),
                payload,
            };
            let raw = canonical_json(&ServerMessage::Signed(envelope)).unwrap();
            let ServerMessage::Signed(envelope) = parse_server_message(raw.as_bytes()).unwrap()
            else {
                panic!("expected signed envelope");
            };
            let verified = envelope.verify(&key.pin()).unwrap();
            check_capability_result(&case, Ok(verified.payload.clone()));
            if case.name == "absent" || case.name == "empty-list" {
                let serialized = serde_json::to_value(verified.payload).unwrap();
                assert!(serialized["devices"][0].get("capabilities").is_none());
            }
        }
    }

    fn candidate(
        kind: CandidateKind,
        provenance: CandidateProvenance,
        addr: Option<&str>,
    ) -> Candidate {
        Candidate {
            kind,
            provenance,
            addr: addr.map(str::to_string),
            generation: DecimalString::from(1),
            observed_at_ms: DecimalString::from(1),
            expires_at_ms: DecimalString::from(2),
        }
    }

    fn signed_snapshot(devices: Vec<RegistryRow>) -> Vec<u8> {
        let payload = SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices,
        });
        let message = ServerMessage::Signed(RawSignedEnvelope {
            key_id: "test-key".to_string(),
            payload: serde_json::to_value(payload).unwrap(),
            sig_hex: "00".repeat(64),
        });
        canonical_json(&message).unwrap().into_bytes()
    }

    #[test]
    fn candidate_entry_caps_include_duplicates() {
        for (kind, cap, addr) in [
            (
                CandidateKind::Lan,
                MAX_LAN_CANDIDATES,
                Some("192.168.1.20:7841"),
            ),
            (
                CandidateKind::Public,
                MAX_PUBLIC_CANDIDATES,
                Some("8.8.8.8:7841"),
            ),
            (CandidateKind::Relay, MAX_RELAY_CANDIDATES, None),
        ] {
            let candidates =
                vec![candidate(kind, CandidateProvenance::SelfReported, addr); cap + 1];
            for payload in [
                SignedPayload::ConnectOffer(ConnectOffer {
                    server_seq: 1.into(),
                    from: "peer".into(),
                    candidates: candidates.clone(),
                    offer_nonce: "n".into(),
                    snapshot_hash: "h".into(),
                    issued_at_ms: 1.into(),
                    expires_at_ms: 2.into(),
                }),
                SignedPayload::ConnectAccepted(ConnectAccepted {
                    server_seq: 1.into(),
                    from: "peer".into(),
                    candidates: candidates.clone(),
                    offer_nonce: "n".into(),
                    issued_at_ms: 1.into(),
                }),
            ] {
                assert!(
                    parse_signed_payload_value(serde_json::to_value(payload).unwrap()).is_err(),
                    "cap+1 duplicate {kind:?} candidates must be refused"
                );
            }
        }
    }

    #[test]
    fn tolerant_snapshot_checks_original_device_count() {
        let oversized = registry_row(public_candidates(MAX_PUBLIC_CANDIDATES + 1));
        assert!(
            matches!(parse_signed_payload_value_tolerating_oversized_snapshot_rows(snapshot_value(vec![oversized.clone(); MAX_REGISTRY_DEVICES + 1])), Err(MessageError::Validation(message)) if message == "registry_snapshot allows at most 50 devices"),
            "original snapshot device cap must precede row dropping"
        );
        let (payload, dropped) =
            parse_signed_payload_value_tolerating_oversized_snapshot_rows(snapshot_value(vec![
                registry_row(vec![]),
                oversized,
            ]))
            .unwrap();
        assert_eq!(dropped.len(), 1);
        assert!(matches!(payload, SignedPayload::RegistrySnapshot(s) if s.devices.len() == 1));
    }

    #[test]
    fn enrollment_decode_rejects_forged_typed_snapshot() {
        let account = AccountSigningKeyPair::from_seed("account", [1; 32]);
        let response = serde_json::json!({"device_token":"token", "token_expires_at_ms":"1000", "account_signing_key":account.pin(), "registry_snapshot":{"key_id":"account", "payload":{"type":"registry_snapshot","server_seq":"1","devices":[]}, "sig_hex":"00".repeat(64)}});
        let response =
            parse_enrollment_response(&json::canonical_bytes(&response).unwrap()).unwrap();
        let raw: RawSignedEnvelope =
            serde_json::from_value(serde_json::to_value(response.registry_snapshot).unwrap())
                .unwrap();
        assert!(raw.verify(&account.pin()).is_err());
        let source = include_str!("message.rs");
        let enrollment = source
            .split("pub struct EnrollmentResponse {")
            .nth(1)
            .unwrap()
            .split('}')
            .next()
            .unwrap();
        assert!(
            enrollment.contains("pub registry_snapshot: RawSignedEnvelope"),
            "unverified bootstrap snapshot must stay raw"
        );
        let prefix = source
            .split("pub struct SignedEnvelope {")
            .next()
            .unwrap()
            .rsplit("#[derive(")
            .next()
            .unwrap();
        assert!(
            !prefix.contains("Deserialize"),
            "verified envelope must not permit direct Deserialize"
        );
    }

    #[test]
    fn pipe_token_decode_uses_constant_time_mac_verification() {
        let source = include_str!("message.rs");
        let decode = source
            .split("pub fn decode(token:")
            .nth(1)
            .unwrap()
            .split("pub fn verify_for(")
            .next()
            .unwrap();
        assert!(
            decode.contains(".verify_slice(mac)"),
            "production PipeToken::decode must use HMAC verify_slice"
        );
        assert!(
            !decode.contains("mac !=")
                && !decode.contains("mac ==")
                && !decode.contains("expected_mac"),
            "ordinary MAC equality must not appear in production decode"
        );
    }

    #[test]
    fn server_message_depth_boundary_and_quoted_brackets_match_parser() {
        for (open, close) in [(r#"{"a":"#, "}"), ("[", "]")] {
            for (depth, accepted) in [(128, true), (129, false)] {
                let nested = format!("{}null{}", open.repeat(depth - 1), close.repeat(depth - 1));
                let bytes = format!(r#"{{"type":"relay_ready","future":{nested}}}"#);
                let result = parse_server_message(bytes.as_bytes());
                if accepted {
                    assert!(result.is_ok(), "depth 128 must be accepted: {result:?}");
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(MessageError::Json(json::JsonError::NestingDepthExceeded {
                                max: 128
                            }))
                        ),
                        "depth 129 must be refused: {result:?}"
                    );
                }
            }
        }
        for string in [
            "[{".repeat(1000),
            r#"\"[{"#.repeat(1000),
            r#"\\"#.repeat(1000),
        ] {
            let bytes =
                serde_json::to_vec(&serde_json::json!({"type":"relay_ready", "future":string}))
                    .unwrap();
            assert!(
                parse_server_message(&bytes).is_ok(),
                "quoted brackets and escaped quotes/backslashes must not add nesting"
            );
        }
        assert!(
            parse_server_message(br#"{"type":"relay_ready","future":"\\","[ { ] }":"[{"}"#).is_ok()
        );
    }

    #[test]
    fn server_message_parse_reports_the_json_depth_limit() {
        let deeply_nested = format!(
            "{{\"deep\":{}\"leaf\"{}}}",
            "[".repeat(json::MAX_NESTING_DEPTH),
            "]".repeat(json::MAX_NESTING_DEPTH)
        );
        assert_eq!(
            parse_server_message(deeply_nested.as_bytes()),
            Err(MessageError::Json(json::JsonError::NestingDepthExceeded {
                max: json::MAX_NESTING_DEPTH
            }))
        );
    }

    #[test]
    fn signed_snapshot_validation_is_deferred_until_after_outer_parse() {
        let bytes = signed_snapshot(vec![registry_row(Vec::new()); MAX_REGISTRY_DEVICES + 1]);
        let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
            panic!("expected signed registry snapshot");
        };
        assert!(matches!(
            parse_signed_payload_value(raw.payload),
            Err(MessageError::Validation(message))
                if message == "registry_snapshot allows at most 50 devices"
        ));
    }

    #[test]
    fn candidate_cap_counts_distinct_addresses_per_kind() {
        let candidates = vec![
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.1:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::SelfReported,
                Some("203.0.113.1:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.2:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.3:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.4:7841"),
            ),
        ];

        assert!(validate_candidates(&candidates).is_ok());
    }

    #[test]
    fn candidate_caps_are_independent_between_kinds() {
        let addresses = (1..=MAX_PUBLIC_CANDIDATES)
            .map(|octet| format!("203.0.113.{octet}:7841"))
            .collect::<Vec<_>>();
        let mut candidates = addresses
            .iter()
            .map(|address| {
                candidate(
                    CandidateKind::Public,
                    CandidateProvenance::Observed,
                    Some(address),
                )
            })
            .collect::<Vec<_>>();
        candidates.push(candidate(
            CandidateKind::Lan,
            CandidateProvenance::Observed,
            Some("192.168.1.1:7841"),
        ));

        assert!(validate_candidates(&candidates).is_ok());
    }

    #[test]
    fn candidate_update_accepts_sixteen_public_candidates_and_refuses_seventeen() {
        let addresses = (1..=MAX_PUBLIC_CANDIDATES)
            .map(|octet| format!("203.0.113.{octet}:7841"))
            .collect::<Vec<_>>();
        let candidates = addresses
            .iter()
            .map(|address| {
                candidate(
                    CandidateKind::Public,
                    CandidateProvenance::Observed,
                    Some(address),
                )
            })
            .collect::<Vec<_>>();

        assert!(validate_candidates(&candidates).is_ok());

        let mut one_over = candidates;
        let extra = "203.0.114.1:7841";
        one_over.push(candidate(
            CandidateKind::Public,
            CandidateProvenance::Observed,
            Some(extra),
        ));
        assert!(matches!(
            validate_candidates(&one_over),
            Err(MessageError::Validation(message)) if message.contains(&format!("{MAX_PUBLIC_CANDIDATES} public"))
        ));
    }

    #[test]
    fn duplicate_addresses_do_not_remove_rows_from_parsed_output() {
        let candidates = vec![
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.1:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::SelfReported,
                Some("203.0.113.1:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.2:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.3:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.4:7841"),
            ),
        ];
        let bytes = signed_snapshot(vec![registry_row(candidates)]);
        let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
            panic!("expected signed registry snapshot");
        };
        let SignedPayload::RegistrySnapshot(snapshot) =
            parse_signed_payload_value(raw.payload).unwrap()
        else {
            panic!("expected signed registry snapshot");
        };

        assert_eq!(snapshot.devices[0].candidates.len(), 5);
        assert!(snapshot.devices[0].candidates.iter().any(|candidate| {
            candidate.provenance == CandidateProvenance::Observed
                && candidate.addr.as_deref() == Some("203.0.113.1:7841")
        }));
        assert!(snapshot.devices[0].candidates.iter().any(|candidate| {
            candidate.provenance == CandidateProvenance::SelfReported
                && candidate.addr.as_deref() == Some("203.0.113.1:7841")
        }));
    }

    #[test]
    fn oversized_snapshot_row_is_dropped_without_dropping_valid_rows() {
        let addresses = (1..=MAX_PUBLIC_CANDIDATES + 1)
            .map(|octet| format!("203.0.113.{octet}:7841"))
            .collect::<Vec<_>>();
        let oversized = registry_row(
            addresses
                .iter()
                .map(|address| {
                    candidate(
                        CandidateKind::Public,
                        CandidateProvenance::Observed,
                        Some(address),
                    )
                })
                .collect(),
        );
        let valid = registry_row(Vec::new());
        let bytes = signed_snapshot(vec![oversized, valid.clone()]);
        let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
            panic!("expected signed registry snapshot");
        };

        let (SignedPayload::RegistrySnapshot(snapshot), dropped) =
            parse_signed_payload_value_tolerating_oversized_snapshot_rows(raw.payload).unwrap()
        else {
            panic!("expected signed registry snapshot");
        };
        assert_eq!(snapshot.devices, vec![valid]);
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].name, "device");
    }

    #[test]
    fn within_cap_snapshot_rows_are_unchanged_by_tolerance() {
        let row = registry_row(vec![
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.1:7841"),
            ),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::SelfReported,
                Some("203.0.113.1:7841"),
            ),
        ]);
        let bytes = signed_snapshot(vec![row.clone()]);
        let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
            panic!("expected signed registry snapshot");
        };

        let (SignedPayload::RegistrySnapshot(snapshot), dropped) =
            parse_signed_payload_value_tolerating_oversized_snapshot_rows(raw.payload).unwrap()
        else {
            panic!("expected signed registry snapshot");
        };
        assert_eq!(snapshot.devices, vec![row]);
        assert!(dropped.is_empty());
    }

    #[test]
    fn candidates_without_addresses_are_counted_separately() {
        let candidates = vec![
            candidate(CandidateKind::Relay, CandidateProvenance::Observed, None),
            candidate(
                CandidateKind::Relay,
                CandidateProvenance::SelfReported,
                None,
            ),
        ];

        assert!(matches!(
            validate_candidates(&candidates),
            Err(MessageError::Validation(message)) if message.contains("1 relay")
        ));
    }

    #[test]
    fn registry_row_rejects_over_cap_before_validating_excess_candidate() {
        let candidate = Candidate {
            kind: CandidateKind::Lan,
            provenance: CandidateProvenance::SelfReported,
            addr: Some("192.168.1.10:7841".to_string()),
            generation: DecimalString::from(1),
            observed_at_ms: DecimalString::from(1),
            expires_at_ms: DecimalString::from(2),
        };
        let mut candidates = (1..=MAX_LAN_CANDIDATES)
            .map(|octet| Candidate {
                addr: Some(format!("192.168.1.{octet}:7841")),
                ..candidate.clone()
            })
            .collect::<Vec<_>>();
        candidates.push(Candidate {
            addr: Some("not-a-socket-address".to_string()),
            ..candidate
        });
        let bytes = signed_snapshot(vec![registry_row(candidates)]);
        let ServerMessage::Signed(raw) = parse_server_message(&bytes).unwrap() else {
            panic!("expected signed registry snapshot");
        };
        assert!(matches!(
            parse_signed_payload_value(raw.payload),
            Err(MessageError::Validation(message))
                if message.contains(&format!("at most {MAX_LAN_CANDIDATES} lan"))
        ));
    }

    /// Assert a refusal from `serde` decoding whose message contains `needle`.
    #[track_caller]
    fn assert_decode_refusal<T: fmt::Debug>(result: Result<T, MessageError>, needle: &str) {
        match result {
            Err(MessageError::Serde(message)) => assert!(
                message.contains(needle),
                "expected a decode refusal naming {needle:?}, got {message:?}"
            ),
            other => panic!("expected a decode refusal naming {needle:?}, got {other:?}"),
        }
    }

    /// Assert a refusal from post-decode validation whose message contains
    /// `needle`.
    #[track_caller]
    fn assert_validation_refusal<T: fmt::Debug>(result: Result<T, MessageError>, needle: &str) {
        match result {
            Err(MessageError::Validation(message)) => assert!(
                message.contains(needle),
                "expected a validation refusal naming {needle:?}, got {message:?}"
            ),
            other => panic!("expected a validation refusal naming {needle:?}, got {other:?}"),
        }
    }

    /// `raw` with one extra top-level field appended.
    fn with_smuggled_field(raw: &str) -> String {
        format!("{},\"smuggled\":\"x\"}}", &raw[..raw.len() - 1])
    }

    fn to_payload_value(payload: SignedPayload) -> Value {
        serde_json::to_value(payload).unwrap()
    }

    fn snapshot_value(devices: Vec<RegistryRow>) -> Value {
        to_payload_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1),
            devices,
        }))
    }

    fn tombstone(enrollment_id: &str, supersession_generation: Option<u64>) -> Tombstone {
        Tombstone {
            server_seq: DecimalString::from(1),
            x25519_pubkey_hex: "11".repeat(32),
            enrollment_id: enrollment_id.to_string(),
            generation: DecimalString::from(1),
            supersession_generation: supersession_generation.map(DecimalString::from),
            issued_at_ms: DecimalString::from(1),
        }
    }

    fn lan(addr: &str) -> Candidate {
        candidate(
            CandidateKind::Lan,
            CandidateProvenance::SelfReported,
            Some(addr),
        )
    }

    fn public_candidates(count: usize) -> Vec<Candidate> {
        (1..=count)
            .map(|octet| {
                candidate(
                    CandidateKind::Public,
                    CandidateProvenance::Observed,
                    Some(&format!("203.0.113.{octet}:7841")),
                )
            })
            .collect()
    }

    /// Device-to-server messages refuse fields their schema does not name
    /// (rdv-wire §1.2: "Unknown top-level fields → reject for device→server
    /// messages (anti-smuggling)"). Each message struct opts in separately
    /// with `deny_unknown_fields`, so every type is checked on its own.
    #[test]
    fn device_to_server_messages_refuse_unknown_fields() {
        let client_messages = [
            r#"{"type":"hello","seq":"1","challenge_id":"c","ed25519_sig_hex":"00","x25519_proof_hex":"00"}"#,
            r#"{"type":"relay_hello","challenge_id":"c","ed25519_sig_hex":"00","x25519_proof_hex":"00"}"#,
            r#"{"type":"candidate_update","seq":"2","listen_port":"7841"}"#,
            r#"{"type":"connect_request","seq":"2","to":"peer","offer_nonce":"n"}"#,
            r#"{"type":"connect_accept","seq":"2","offer_nonce":"n","candidates":[]}"#,
            r#"{"type":"relay_open","seq":"2","to":"peer","nonce":"n"}"#,
            r#"{"type":"tombstone_ack","seq":"2","x25519_pubkey_hex":"11","generation":"1"}"#,
        ];
        for raw in client_messages {
            if let Err(error) = parse_client_message(raw.as_bytes()) {
                panic!("{raw} must parse: {error}");
            }
            assert_decode_refusal(
                parse_client_message(with_smuggled_field(raw).as_bytes()),
                "unknown field `smuggled`",
            );
        }

        let challenge_request = r#"{"x25519_pubkey_hex":"11","ed25519_pubkey_hex":"22","device_name":"d","platform":"p"}"#;
        assert!(parse_enroll_challenge_request(challenge_request.as_bytes()).is_ok());
        assert_decode_refusal(
            parse_enroll_challenge_request(with_smuggled_field(challenge_request).as_bytes()),
            "unknown field `smuggled`",
        );

        let enroll_request =
            r#"{"challenge_id":"c","ed25519_sig_hex":"00","x25519_proof_hex":"00"}"#;
        assert!(parse_enroll_request(enroll_request.as_bytes()).is_ok());
        assert_decode_refusal(
            parse_enroll_request(with_smuggled_field(enroll_request).as_bytes()),
            "unknown field `smuggled`",
        );
    }

    /// A registry row inside a signed payload refuses unknown fields. Server
    /// messages tolerate unknown fields in general, but rdv-wire §1.2 carves
    /// out the payload of a signature envelope.
    #[test]
    fn signed_registry_row_refuses_unknown_fields() {
        let mut payload = snapshot_value(vec![registry_row(Vec::new())]);
        assert!(parse_signed_payload_value(payload.clone()).is_ok());

        payload["devices"][0]["smuggled"] = Value::String("x".into());
        assert_decode_refusal(
            parse_signed_payload_value(payload),
            "unknown field `smuggled`",
        );
    }

    /// The first control-WS message is `hello` with `seq` exactly "1"
    /// (rdv-wire §13 message table: `hello {type, seq:"1", ...}`).
    #[test]
    fn hello_refuses_any_seq_other_than_one() {
        let hello = |seq: &str| {
            format!(
                r#"{{"type":"hello","seq":"{seq}","challenge_id":"c","ed25519_sig_hex":"00","x25519_proof_hex":"00"}}"#
            )
        };
        assert!(parse_client_message(hello("1").as_bytes()).is_ok());

        assert_validation_refusal(
            parse_client_message(hello("2").as_bytes()),
            "hello seq must be the decimal string '1'",
        );
    }

    /// `candidate_update` bounds each candidate list and requires every
    /// entry to be a socket address. Without these refusals an update could
    /// carry any number of entries, or entries that are not addresses.
    #[test]
    fn candidate_update_bounds_and_address_checks_refuse_bad_lists() {
        let update = |lan: &[String], public: &[String]| {
            serde_json::to_vec(&serde_json::json!({
                "type": "candidate_update",
                "seq": "2",
                "listen_port": "7841",
                "lan_candidates": lan.iter().map(|addr| serde_json::json!({"addr": addr})).collect::<Vec<_>>(),
                "public_candidates": public.iter().map(|addr| serde_json::json!({"addr": addr})).collect::<Vec<_>>(),
            }))
            .unwrap()
        };
        let addrs = |prefix: &str, count: usize| {
            (1..=count)
                .map(|octet| format!("{prefix}.{octet}:7841"))
                .collect::<Vec<_>>()
        };
        let full_lan = addrs("192.168.1", MAX_LAN_CANDIDATES);
        let full_public = addrs("203.0.113", MAX_PUBLIC_CANDIDATES);
        assert!(parse_client_message(&update(&full_lan, &full_public)).is_ok());

        assert_validation_refusal(
            parse_client_message(&update(&addrs("192.168.1", MAX_LAN_CANDIDATES + 1), &[])),
            &format!("candidate_update allows at most {MAX_LAN_CANDIDATES} lan_candidates"),
        );
        assert_validation_refusal(
            parse_client_message(&update(&[], &addrs("203.0.113", MAX_PUBLIC_CANDIDATES + 1))),
            &format!("candidate_update allows at most {MAX_PUBLIC_CANDIDATES} public_candidates"),
        );
        assert_validation_refusal(
            parse_client_message(&update(&["lan-not-an-address".to_string()], &[])),
            "invalid socket address 'lan-not-an-address'",
        );
        assert_validation_refusal(
            parse_client_message(&update(&[], &["public-not-an-address".to_string()])),
            "invalid socket address 'public-not-an-address'",
        );
    }

    /// Candidate records follow rdv-wire §13: `addr` stays absent for
    /// `kind:"relay"`, and lan/public candidates carry a socket address.
    /// `connect_accept` is checked here because its candidates reach
    /// validation only through the candidate-list check.
    #[test]
    fn connect_accept_refuses_malformed_candidates() {
        let accept = |candidates: Vec<Candidate>| {
            serde_json::to_vec(&ClientMessage::ConnectAccept(ConnectAccept {
                seq: DecimalString::from(2),
                offer_nonce: "n".to_string(),
                candidates,
            }))
            .unwrap()
        };
        let relay = candidate(CandidateKind::Relay, CandidateProvenance::Observed, None);
        assert!(parse_client_message(&accept(vec![
            lan("192.168.1.2:7841"),
            candidate(
                CandidateKind::Public,
                CandidateProvenance::Observed,
                Some("203.0.113.2:7841"),
            ),
            relay.clone(),
        ]))
        .is_ok());

        assert_validation_refusal(
            parse_client_message(&accept(vec![Candidate {
                addr: Some("203.0.113.9:7841".to_string()),
                ..relay
            }])),
            "relay candidates must not carry an addr",
        );
        assert_validation_refusal(
            parse_client_message(&accept(vec![candidate(
                CandidateKind::Lan,
                CandidateProvenance::SelfReported,
                None,
            )])),
            "lan/public candidates must carry an addr",
        );
        assert_validation_refusal(
            parse_client_message(&accept(vec![lan("not-an-address")])),
            "invalid socket address 'not-an-address'",
        );
    }

    /// Every signed payload type that carries candidates or a registry row
    /// validates them after decoding. Each type reaches validation through
    /// its own match arm, so each is checked with a malformed address.
    #[test]
    fn signed_payload_types_validate_their_rows_and_candidates() {
        let bad = || vec![lan("not-an-address")];
        let good = || vec![lan("192.168.1.2:7841")];
        let delta = |candidates| {
            SignedPayload::RegistryDelta(RegistryDelta {
                server_seq: DecimalString::from(1),
                device: registry_row(candidates),
                change: RegistryChange::Updated,
            })
        };
        let offer = |candidates| {
            SignedPayload::ConnectOffer(ConnectOffer {
                server_seq: DecimalString::from(1),
                from: "peer".to_string(),
                candidates,
                offer_nonce: "n".to_string(),
                snapshot_hash: "h".to_string(),
                issued_at_ms: DecimalString::from(1),
                expires_at_ms: DecimalString::from(2),
            })
        };
        let accepted = |candidates| {
            SignedPayload::ConnectAccepted(ConnectAccepted {
                server_seq: DecimalString::from(1),
                from: "peer".to_string(),
                candidates,
                offer_nonce: "n".to_string(),
                issued_at_ms: DecimalString::from(1),
            })
        };
        let joined = |candidates| {
            SignedPayload::DeviceJoined(DeviceJoined {
                server_seq: DecimalString::from(1),
                device: registry_row(candidates),
                issued_at_ms: DecimalString::from(1),
                join_event_id: "join".to_string(),
            })
        };
        type Build = fn(Vec<Candidate>) -> SignedPayload;
        let builders: [(&str, Build); 4] = [
            ("registry_delta", delta),
            ("connect_offer", offer),
            ("connect_accepted", accepted),
            ("device_joined", joined),
        ];
        for (name, build) in builders {
            if let Err(error) = parse_signed_payload_value(to_payload_value(build(good()))) {
                panic!("valid {name} must parse: {error}");
            }
            assert_validation_refusal(
                parse_signed_payload_value(to_payload_value(build(bad()))),
                "invalid socket address 'not-an-address'",
            );
        }
    }

    /// A supersession watermark only means something for a named enrollment
    /// lineage, so `supersession_generation` and `enrollment_id` travel
    /// together on a registry row, and a tombstone carrying a watermark names
    /// its lineage.
    #[test]
    fn lineage_fields_are_refused_when_only_half_present() {
        let row = |enrollment_id: &str, supersession_generation: Option<u64>| RegistryRow {
            enrollment_id: enrollment_id.to_string(),
            supersession_generation: supersession_generation.map(DecimalString::from),
            ..registry_row(Vec::new())
        };
        assert!(parse_signed_payload_value(snapshot_value(vec![row("e1", Some(3))])).is_ok());
        assert_validation_refusal(
            parse_signed_payload_value(snapshot_value(vec![row("", Some(3))])),
            "registry row with supersession_generation must carry enrollment_id",
        );
        assert_validation_refusal(
            parse_signed_payload_value(snapshot_value(vec![row("e1", None)])),
            "registry row with enrollment_id must carry supersession_generation",
        );

        let tombstone_value = |enrollment_id, generation| {
            to_payload_value(SignedPayload::Tombstone(tombstone(
                enrollment_id,
                generation,
            )))
        };
        assert!(parse_signed_payload_value(tombstone_value("e1", Some(3))).is_ok());
        assert_validation_refusal(
            parse_signed_payload_value(tombstone_value("", Some(3))),
            "tombstone with supersession_generation must carry enrollment_id",
        );
    }

    /// `supersession_generation` is a canonical decimal string that fits a
    /// u64 (rdv-wire §1.2: numeric quantities are decimal strings). The
    /// refusal comes from decoding, which is why these assert `Serde`: the
    /// validation pass repeats the u64 check, and a `Validation` error here
    /// would mean the decode-time check had been lost.
    #[test]
    fn supersession_generation_must_be_a_canonical_u64_decimal_string() {
        let with_generation = |raw: Value| {
            let mut row = serde_json::to_value(RegistryRow {
                enrollment_id: "e1".to_string(),
                supersession_generation: Some(DecimalString::from(3)),
                ..registry_row(Vec::new())
            })
            .unwrap();
            row["supersession_generation"] = raw;
            let mut payload = snapshot_value(Vec::new());
            payload["devices"] = Value::Array(vec![row]);
            payload
        };
        assert!(parse_signed_payload_value(with_generation("18446744073709551615".into())).is_ok());

        assert_decode_refusal(
            parse_signed_payload_value(with_generation("007".into())),
            "decimal-string field must be '0' or a non-zero digit",
        );
        assert_decode_refusal(
            parse_signed_payload_value(with_generation("18446744073709551616".into())),
            "decimal-string out of range",
        );
        assert_decode_refusal(
            parse_signed_payload_value(with_generation(Value::Bool(true))),
            "supersession_generation must be a decimal string, got true",
        );

        let mut tombstone = to_payload_value(SignedPayload::Tombstone(tombstone("e1", Some(3))));
        tombstone["supersession_generation"] = "18446744073709551616".into();
        assert_decode_refusal(
            parse_signed_payload_value(tombstone),
            "decimal-string out of range",
        );
    }

    /// An `epoch_push` must carry a JWS (rdv-wire §6.4.1); an empty one is
    /// refused before anything tries to parse it.
    #[test]
    fn epoch_push_payload_refuses_an_empty_jws() {
        let push = |jws: &str| {
            to_payload_value(SignedPayload::EpochPush(EpochPush {
                jws: jws.to_string(),
            }))
        };
        assert!(parse_signed_payload_value(push("a.b.c")).is_ok());

        assert_validation_refusal(
            parse_signed_payload_value(push("")),
            "epoch_push jws must be non-empty",
        );
    }

    /// The tolerant snapshot parser drops a row only for having too many
    /// candidates. Everything else stays fail-closed: a malformed candidate
    /// or half-present lineage in an oversized row still refuses the whole
    /// payload, the device cap still applies, and payloads other than a
    /// snapshot are validated in full.
    #[test]
    fn tolerant_snapshot_parser_keeps_every_other_refusal() {
        let parse = parse_signed_payload_value_tolerating_oversized_snapshot_rows;
        let oversized = || registry_row(public_candidates(MAX_PUBLIC_CANDIDATES + 1));
        let (_, dropped) = parse(snapshot_value(vec![oversized()])).unwrap();
        assert_eq!(dropped.len(), 1);

        let mut bad_address = oversized();
        bad_address.candidates[0].addr = Some("not-an-address".to_string());
        assert_validation_refusal(
            parse(snapshot_value(vec![bad_address])),
            "invalid socket address 'not-an-address'",
        );
        let half_lineage = RegistryRow {
            enrollment_id: "e1".to_string(),
            ..oversized()
        };
        assert_validation_refusal(
            parse(snapshot_value(vec![half_lineage])),
            "registry row with enrollment_id must carry supersession_generation",
        );

        assert!(parse(snapshot_value(vec![
            registry_row(Vec::new());
            MAX_REGISTRY_DEVICES
        ]))
        .is_ok());
        assert_validation_refusal(
            parse(snapshot_value(vec![
                registry_row(Vec::new());
                MAX_REGISTRY_DEVICES + 1
            ])),
            &format!("registry_snapshot allows at most {MAX_REGISTRY_DEVICES} devices"),
        );

        let offer = |addr: &str| {
            to_payload_value(SignedPayload::ConnectOffer(ConnectOffer {
                server_seq: DecimalString::from(1),
                from: "peer".to_string(),
                candidates: vec![lan(addr)],
                offer_nonce: "n".to_string(),
                snapshot_hash: "h".to_string(),
                issued_at_ms: DecimalString::from(1),
                expires_at_ms: DecimalString::from(2),
            }))
        };
        assert!(parse(offer("192.168.1.2:7841")).is_ok());
        assert_validation_refusal(
            parse(offer("not-an-address")),
            "invalid socket address 'not-an-address'",
        );
    }
}
