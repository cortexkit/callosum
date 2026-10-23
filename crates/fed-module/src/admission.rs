//! Org admission primitives.
//!
//! This module keeps the security-sensitive decision pure.  It verifies the
//! service binding and the account-JWKS result before the runtime publishes any
//! session authority, while the runtime owns the generation-scoped gate that
//! holds the result until final installation.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fed_core::{
    rdv::canonical_payload_digest,
    rdv::{
        check_device_epoch, verify_device_record_for_account, DeviceEpochCheck, DeviceRecord,
        FedCloudKeyPin,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::roster::{DomainGenerationSet, OrgMembership, Provenance, RosterEntry};

pub const ADMISSION_FACTS_SCHEMA: u64 = 1;
pub const ADMISSION_FACTS_MAX_BYTES: usize = 4096;
pub const ADMISSION_FACTS_MAX_DEPTH: usize = 3;
/// The largest role value that keeps the maximal member package exactly at the
/// daemon's admission-facts wire budget when every other field uses its longest
/// valid value.
pub const ADMISSION_FACTS_MAX_ROLE_BYTES: usize = 3779;
pub const SERVICE_BINDING_TYP: &str = "transport_binding";
pub const SERVICE_BINDING_ALG: &str = "EdDSA";
pub const SERVICE_JWT_TYP: &str = "service_jwt";
pub const SERVICE_JWT_CLASS: &str = "service";
pub const SERVICE_JWT_ISSUER: &str = "https://account.cortexkit.io";
pub const SERVICE_JWT_AUDIENCE: &str = "cortexkit-fed";
pub const CLOCK_SKEW_MS: u64 = 30_000;

/// The service-key-signed payload.  Numeric times remain decimal strings so
/// the payload can use fed-core's strict canonical JSON serializer, which
/// deliberately rejects JSON number literals in signed artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceTransportBinding {
    pub typ: String,
    pub org: String,
    pub service_principal_ulid: String,
    pub x25519_static_hex: String,
    pub iat: String,
    pub exp: String,
    pub sig_hex: String,
}

impl ServiceTransportBinding {
    pub fn new(
        org: impl Into<String>,
        service_principal_ulid: impl Into<String>,
        x25519_static_hex: impl Into<String>,
        iat_ms: u64,
        exp_ms: u64,
        sig_hex: impl Into<String>,
    ) -> Self {
        Self {
            typ: SERVICE_BINDING_TYP.to_string(),
            org: org.into(),
            service_principal_ulid: service_principal_ulid.into(),
            x25519_static_hex: x25519_static_hex.into(),
            iat: iat_ms.to_string(),
            exp: exp_ms.to_string(),
            sig_hex: sig_hex.into(),
        }
    }

    pub fn signed(
        org: impl Into<String>,
        service_principal_ulid: impl Into<String>,
        x25519_static_hex: impl Into<String>,
        iat_ms: u64,
        exp_ms: u64,
        service_key: &SigningKey,
    ) -> Result<Self, String> {
        let mut binding = Self::new(
            org,
            service_principal_ulid,
            x25519_static_hex,
            iat_ms,
            exp_ms,
            String::new(),
        );
        let digest = binding.payload_digest()?;
        binding.sig_hex = hex::encode(service_key.sign(&digest).to_bytes());
        Ok(binding)
    }

    pub fn payload_value(&self) -> Value {
        json!({
            "typ": self.typ,
            "org": self.org,
            "service_principal_ulid": self.service_principal_ulid,
            "x25519_static_hex": self.x25519_static_hex,
            "iat": self.iat,
            "exp": self.exp,
        })
    }

    fn payload_digest(&self) -> Result<[u8; 32], String> {
        canonical_payload_digest(&self.payload_value()).map_err(|error| error.to_string())
    }
}

/// The enrolled Ed25519 key returned by the principal-registry seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledServicePubkey {
    pub ed25519_pubkey_hex: String,
    /// The registry watermark at which this key was observed.  A row older
    /// than the caller's bundle watermark is never a usable positive lookup.
    pub watermark: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServicePubkeyLookupError {
    Unavailable,
    Unauthenticated,
    StalerThanWatermark,
    Malformed(String),
}

/// The lookup is deliberately a typed seam: the daemon does not invent an
/// HTTP client for principal-registry access and every error remains fail-closed.
pub trait ServicePubkeyLookup: Send + Sync {
    fn lookup(
        &self,
        service_principal_ulid: &str,
        watermark: u64,
    ) -> Result<EnrolledServicePubkey, ServicePubkeyLookupError>;
}

impl<F> ServicePubkeyLookup for F
where
    F: Fn(&str, u64) -> Result<EnrolledServicePubkey, ServicePubkeyLookupError> + Send + Sync,
{
    fn lookup(
        &self,
        service_principal_ulid: &str,
        watermark: u64,
    ) -> Result<EnrolledServicePubkey, ServicePubkeyLookupError> {
        self(service_principal_ulid, watermark)
    }
}

/// The account-JWKS verifier seam.  The worker's JwksVerifier is the concrete
/// implementation; fed only consumes this already-verified result.
///
/// UNWIRED: no production code implements or calls this. It is reserved for a
/// service-principal flow that does not exist yet.
///
/// Before enabling it, check its verification behaviour against the account
/// service's signing-key arrangement AS IT STANDS AT THAT TIME — which keys are
/// published, how many are valid at once during a rotation, and how a key is
/// selected for a given token. Those are the properties a verifier can silently
/// disagree with, and the disagreement surfaces as refused-but-valid tokens,
/// which on an authorization path fails toward locking legitimate callers out.
///
/// The account-JWT and epoch-push paths are separately conformant against that
/// arrangement. That says nothing about this seam: it is a different consumer
/// with its own claim schema (`ServiceJwtClaims` below), so it can diverge on
/// exactly the points those paths never exercise.
pub trait AccountJwksVerifier: Send + Sync {
    fn verify(&self, compact_jws: &str) -> Result<ServiceJwtClaims, JwtVerificationError>;
}

impl<F> AccountJwksVerifier for F
where
    F: Fn(&str) -> Result<ServiceJwtClaims, JwtVerificationError> + Send + Sync,
{
    fn verify(&self, compact_jws: &str) -> Result<ServiceJwtClaims, JwtVerificationError> {
        self(compact_jws)
    }
}

/// Claims returned by the account-JWKS seam after authenticity checks.  The
/// verifier sets `exact_schema` only after rejecting unknown or missing claims;
/// retaining that bit makes the phase-2 schema check explicit at this boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceJwtClaims {
    pub alg: String,
    pub issuer: String,
    pub audience: String,
    pub typ: String,
    pub class: String,
    pub org: String,
    pub service_principal_ulid: String,
    pub epoch: u64,
    pub iat_ms: u64,
    pub exp_ms: u64,
    pub exact_schema: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtVerificationError {
    UnsupportedAlgorithm(String),
    BadSignature,
    KeyUnavailable,
    Temporal(String),
    BadSchema(String),
    UnknownType(String),
    Other(String),
}

/// Optional A4 composition for a member-side admission.  It is evaluated by
/// the same predicate before a member route can publish authority.
#[derive(Debug, Clone, Copy)]
pub struct A4AdmissionInputs<'a> {
    pub envelope: &'a Value,
    pub fed_cloud_key: &'a FedCloudKeyPin,
    pub expected_account_ulid: &'a str,
    pub recorded_epoch: Option<u64>,
    pub recorded_device_x25519: Option<&'a str>,
}

/// All inputs needed for one atomic org transport decision.
#[derive(Clone, Copy)]
pub struct OrgTransportBindingInputs<'a> {
    pub live_session_static: &'a str,
    pub expected_org: &'a str,
    pub service_principal_ulid: &'a str,
    pub binding: &'a ServiceTransportBinding,
    pub service_jwt: &'a str,
    pub bundle_epoch_watermark: u64,
    pub roster_entry: &'a RosterEntry,
    pub now_ms: u64,
    pub enrolled_service_pubkey_lookup: &'a dyn ServicePubkeyLookup,
    pub account_jwks_verifier: &'a dyn AccountJwksVerifier,
    pub member_a4: Option<A4AdmissionInputs<'a>>,
}

/// Short alias matching the spec's `verify_org_transport_binding(inputs)` API.
pub type OrgTransportInputs<'a> = OrgTransportBindingInputs<'a>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgTransportAdmission {
    pub peer_static: String,
    pub org: String,
    pub service_principal_ulid: String,
    pub jwt_epoch: u64,
    pub member_device_record: Option<DeviceRecord>,
}

/// Org-scoped session authority snapshot.
///
/// See `F12-GEN-SET` in `.cortexkit/internal-docs/designs/f12-authority-domains.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgAuthoritySnapshot {
    pub org: String,
    pub generations: DomainGenerationSet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrgBindingRefusal {
    BadBinding(String),
    WrongSessionStatic { expected: String, actual: String },
    JwtRefused(String),
    PubkeySeamUnavailable,
    PubkeySeamUnauthenticated,
    PubkeyStalerThanWatermark,
    EpochStale { claim: u64, watermark: u64 },
    OrgDissolved,
    OrgSuspended,
    OrgNotAdmitted,
    WrongOrg { expected: String, actual: String },
    WrongServicePrincipal { expected: String, actual: String },
    A4Refused(String),
    A4WrongSessionStatic { expected: String, actual: String },
    A4WrongAccount { expected: String, actual: String },
    DeviceEpochStale,
    DeviceEpochConflict,
}

impl fmt::Display for OrgBindingRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadBinding(reason) => write!(formatter, "bad transport binding: {reason}"),
            Self::WrongSessionStatic { expected, actual } => write!(
                formatter,
                "transport binding static does not match live session: expected {expected}, got {actual}"
            ),
            Self::JwtRefused(reason) => write!(formatter, "service JWT refused: {reason}"),
            Self::PubkeySeamUnavailable => formatter.write_str("service pubkey lookup unavailable"),
            Self::PubkeySeamUnauthenticated => {
                formatter.write_str("service pubkey lookup was unauthenticated")
            }
            Self::PubkeyStalerThanWatermark => {
                formatter.write_str("service pubkey lookup is older than its watermark")
            }
            Self::EpochStale { claim, watermark } => {
                write!(formatter, "service JWT epoch {claim} is older than watermark {watermark}")
            }
            Self::OrgDissolved => formatter.write_str("organization is dissolved"),
            Self::OrgSuspended => formatter.write_str("organization membership is suspended"),
            Self::OrgNotAdmitted => formatter.write_str("organization is not admitted"),
            Self::WrongOrg { expected, actual } => {
                write!(formatter, "organization mismatch: expected {expected}, got {actual}")
            }
            Self::WrongServicePrincipal { expected, actual } => write!(
                formatter,
                "service principal mismatch: expected {expected}, got {actual}"
            ),
            Self::A4Refused(reason) => write!(formatter, "A4 refused: {reason}"),
            Self::A4WrongSessionStatic { expected, actual } => write!(
                formatter,
                "A4 device static does not match live session: expected {expected}, got {actual}"
            ),
            Self::A4WrongAccount { expected, actual } => {
                write!(formatter, "A4 account mismatch: expected {expected}, got {actual}")
            }
            Self::DeviceEpochStale => formatter.write_str("A4 device epoch is stale"),
            Self::DeviceEpochConflict => formatter.write_str("A4 equal epoch has conflicting payload"),
        }
    }
}

impl std::error::Error for OrgBindingRefusal {}

/// Verify the complete 1.3 predicate in contract order.
///
/// Lookup happens before either artifact can yield a positive result.  This is
/// intentional: an unavailable, unauthenticated, or stale registry seam can
/// never degrade into JWT-only admission.
///
/// NOT CALLED BY PRODUCTION CODE YET, AND THAT IS DELIBERATE. The admission
/// path that will call it carries the org membership assertion and the device
/// record together, and cannot be switched on until the account service can
/// supply consistent inputs for it. Sequencing and prerequisites are in
/// `.cortexkit/internal-docs/designs/f12-authority-domains.md` §12.
///
/// Reachability analysis therefore reports this family as dead code. DO NOT
/// DELETE IT ON THAT REPORT: its tests are what pin the refusal ORDER above,
/// and they exist before anything depends on that order. Deleting an unwired
/// check and rewriting it when the caller finally arrives is how a fail-closed
/// ordering silently becomes fail-open -- the later author writes what the call
/// site needs, which is not the same as what this predicate must refuse.
pub fn verify_org_transport_binding(
    inputs: OrgTransportBindingInputs<'_>,
) -> Result<OrgTransportAdmission, OrgBindingRefusal> {
    let enrolled = inputs
        .enrolled_service_pubkey_lookup
        .lookup(inputs.service_principal_ulid, inputs.bundle_epoch_watermark)
        .map_err(|error| match error {
            ServicePubkeyLookupError::Unavailable => OrgBindingRefusal::PubkeySeamUnavailable,
            ServicePubkeyLookupError::Unauthenticated => {
                OrgBindingRefusal::PubkeySeamUnauthenticated
            }
            ServicePubkeyLookupError::StalerThanWatermark => {
                OrgBindingRefusal::PubkeyStalerThanWatermark
            }
            ServicePubkeyLookupError::Malformed(reason) => OrgBindingRefusal::BadBinding(reason),
        })?;
    if enrolled.watermark < inputs.bundle_epoch_watermark {
        return Err(OrgBindingRefusal::PubkeyStalerThanWatermark);
    }

    verify_binding(inputs.binding, &enrolled.ed25519_pubkey_hex, inputs.now_ms)?;
    if inputs.binding.x25519_static_hex != inputs.live_session_static {
        return Err(OrgBindingRefusal::WrongSessionStatic {
            expected: inputs.live_session_static.to_string(),
            actual: inputs.binding.x25519_static_hex.clone(),
        });
    }
    if inputs.binding.org != inputs.expected_org {
        return Err(OrgBindingRefusal::WrongOrg {
            expected: inputs.expected_org.to_string(),
            actual: inputs.binding.org.clone(),
        });
    }
    if inputs.binding.service_principal_ulid != inputs.service_principal_ulid {
        return Err(OrgBindingRefusal::WrongServicePrincipal {
            expected: inputs.service_principal_ulid.to_string(),
            actual: inputs.binding.service_principal_ulid.clone(),
        });
    }

    let claims = inputs
        .account_jwks_verifier
        .verify(inputs.service_jwt)
        .map_err(|error| OrgBindingRefusal::JwtRefused(jwt_error_message(error)))?;
    verify_service_jwt_claims(
        &claims,
        inputs.expected_org,
        inputs.service_principal_ulid,
        inputs.now_ms,
    )?;
    if claims.epoch < inputs.bundle_epoch_watermark {
        return Err(OrgBindingRefusal::EpochStale {
            claim: claims.epoch,
            watermark: inputs.bundle_epoch_watermark,
        });
    }

    match inputs.roster_entry.provenance {
        Provenance::OrgGrant(OrgMembership::Member) => {}
        Provenance::OrgGrant(OrgMembership::Suspended) => {
            return Err(OrgBindingRefusal::OrgSuspended)
        }
        Provenance::OrgGrant(OrgMembership::Dissolved) => {
            return Err(OrgBindingRefusal::OrgDissolved)
        }
        Provenance::OrgGrant(OrgMembership::Tombstoned) => {
            return Err(OrgBindingRefusal::OrgNotAdmitted)
        }
        Provenance::Local(_) => return Err(OrgBindingRefusal::OrgNotAdmitted),
    }
    if inputs.roster_entry.org.as_deref() != Some(inputs.expected_org) {
        return Err(OrgBindingRefusal::WrongOrg {
            expected: inputs.expected_org.to_string(),
            actual: inputs.roster_entry.org.clone().unwrap_or_default(),
        });
    }

    let member_device_record = if let Some(a4) = inputs.member_a4 {
        let roster_account =
            inputs.roster_entry.account.as_deref().ok_or_else(|| {
                OrgBindingRefusal::A4Refused("membership account is absent".into())
            })?;
        // Both account checks report `expected` as the roster's membership
        // account and `actual` as the account the A4 side presents, so one
        // refusal reads the same way whichever check raised it.
        if roster_account != a4.expected_account_ulid {
            return Err(OrgBindingRefusal::A4WrongAccount {
                expected: roster_account.to_string(),
                actual: a4.expected_account_ulid.to_string(),
            });
        }
        let record = verify_device_record_for_account(
            a4.envelope,
            a4.fed_cloud_key,
            roster_account,
            inputs.now_ms,
        )
        .map_err(|error| match error {
            fed_core::rdv::DeviceRecordError::WrongAccount { expected, actual } => {
                OrgBindingRefusal::A4WrongAccount { expected, actual }
            }
            other => OrgBindingRefusal::A4Refused(other.to_string()),
        })?;
        if record.device_x25519 != inputs.live_session_static {
            return Err(OrgBindingRefusal::A4WrongSessionStatic {
                expected: inputs.live_session_static.to_string(),
                actual: record.device_x25519,
            });
        }
        match check_device_epoch(&record, a4.recorded_epoch, a4.recorded_device_x25519)
            .map_err(|error| OrgBindingRefusal::A4Refused(error.to_string()))?
        {
            DeviceEpochCheck::Fresh => {}
            DeviceEpochCheck::Stale => return Err(OrgBindingRefusal::DeviceEpochStale),
            DeviceEpochCheck::ConflictSameEpoch => {
                return Err(OrgBindingRefusal::DeviceEpochConflict)
            }
        }
        Some(record)
    } else {
        None
    };

    Ok(OrgTransportAdmission {
        peer_static: inputs.live_session_static.to_string(),
        org: inputs.expected_org.to_string(),
        service_principal_ulid: inputs.service_principal_ulid.to_string(),
        jwt_epoch: claims.epoch,
        member_device_record,
    })
}

fn verify_binding(
    binding: &ServiceTransportBinding,
    enrolled_pubkey_hex: &str,
    now_ms: u64,
) -> Result<(), OrgBindingRefusal> {
    if binding.typ != SERVICE_BINDING_TYP {
        return Err(OrgBindingRefusal::BadBinding(format!(
            "typ must be {SERVICE_BINDING_TYP}"
        )));
    }
    let iat = parse_decimal(&binding.iat, "iat")?;
    let exp = parse_decimal(&binding.exp, "exp")?;
    if exp <= iat {
        return Err(OrgBindingRefusal::BadBinding(
            "exp must be greater than iat".to_string(),
        ));
    }
    validate_lower_hex(&binding.x25519_static_hex, 32, "x25519_static_hex")?;
    let key_bytes = hex::decode(enrolled_pubkey_hex)
        .map_err(|_| OrgBindingRefusal::BadBinding("enrolled key is not hex".to_string()))?;
    let key_bytes: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| OrgBindingRefusal::BadBinding("enrolled key must be 32 bytes".to_string()))?;
    let verifying_key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| OrgBindingRefusal::BadBinding("enrolled key is not Ed25519".to_string()))?;
    let signature_bytes = hex::decode(&binding.sig_hex)
        .map_err(|_| OrgBindingRefusal::BadBinding("binding signature is not hex".to_string()))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| OrgBindingRefusal::BadBinding("binding signature is malformed".to_string()))?;
    let digest = binding
        .payload_digest()
        .map_err(OrgBindingRefusal::BadBinding)?;
    verifying_key
        .verify_strict(&digest, &signature)
        .map_err(|_| OrgBindingRefusal::BadBinding("binding signature refused".to_string()))?;
    if now_ms > exp.saturating_add(CLOCK_SKEW_MS) {
        return Err(OrgBindingRefusal::BadBinding(
            "binding is expired".to_string(),
        ));
    }
    if now_ms.saturating_add(CLOCK_SKEW_MS) < iat {
        return Err(OrgBindingRefusal::BadBinding(
            "binding is not yet valid".to_string(),
        ));
    }
    Ok(())
}

fn verify_service_jwt_claims(
    claims: &ServiceJwtClaims,
    expected_org: &str,
    expected_service_principal: &str,
    now_ms: u64,
) -> Result<(), OrgBindingRefusal> {
    if claims.alg != SERVICE_BINDING_ALG {
        return Err(OrgBindingRefusal::JwtRefused(
            "unsupported service JWT algorithm".to_string(),
        ));
    }
    if claims.exp_ms <= claims.iat_ms {
        return Err(OrgBindingRefusal::JwtRefused(
            "JWT exp must be greater than iat".to_string(),
        ));
    }
    if now_ms > claims.exp_ms.saturating_add(CLOCK_SKEW_MS) {
        return Err(OrgBindingRefusal::JwtRefused("JWT is expired".to_string()));
    }
    if now_ms.saturating_add(CLOCK_SKEW_MS) < claims.iat_ms {
        return Err(OrgBindingRefusal::JwtRefused(
            "JWT is not yet valid".to_string(),
        ));
    }
    if claims.issuer != SERVICE_JWT_ISSUER {
        return Err(OrgBindingRefusal::JwtRefused("issuer mismatch".to_string()));
    }
    if claims.audience != SERVICE_JWT_AUDIENCE {
        return Err(OrgBindingRefusal::JwtRefused(
            "audience mismatch".to_string(),
        ));
    }
    if claims.typ != SERVICE_JWT_TYP {
        return Err(OrgBindingRefusal::JwtRefused("unknown JWT typ".to_string()));
    }
    if claims.class != SERVICE_JWT_CLASS {
        return Err(OrgBindingRefusal::JwtRefused(
            "service JWT class is not service".to_string(),
        ));
    }
    if !claims.exact_schema {
        return Err(OrgBindingRefusal::JwtRefused(
            "service JWT claim schema is not exact".to_string(),
        ));
    }
    if claims.org != expected_org {
        return Err(OrgBindingRefusal::WrongOrg {
            expected: expected_org.to_string(),
            actual: claims.org.clone(),
        });
    }
    if claims.service_principal_ulid != expected_service_principal {
        return Err(OrgBindingRefusal::WrongServicePrincipal {
            expected: expected_service_principal.to_string(),
            actual: claims.service_principal_ulid.clone(),
        });
    }
    Ok(())
}

fn jwt_error_message(error: JwtVerificationError) -> String {
    match error {
        JwtVerificationError::UnsupportedAlgorithm(reason)
        | JwtVerificationError::Temporal(reason)
        | JwtVerificationError::BadSchema(reason)
        | JwtVerificationError::UnknownType(reason)
        | JwtVerificationError::Other(reason) => reason,
        JwtVerificationError::BadSignature => "JWT signature refused".to_string(),
        JwtVerificationError::KeyUnavailable => "account JWKS key unavailable".to_string(),
    }
}

fn parse_decimal(raw: &str, field: &str) -> Result<u64, OrgBindingRefusal> {
    // An empty string has no digit to reject, so it is refused by name rather
    // than left to the range check, which would misreport it as out of range.
    if raw.is_empty()
        || (raw != "0" && (raw.starts_with('0') || !raw.bytes().all(|byte| byte.is_ascii_digit())))
    {
        return Err(OrgBindingRefusal::BadBinding(format!(
            "{field} must be an unsigned decimal string"
        )));
    }
    raw.parse::<u64>()
        .map_err(|_| OrgBindingRefusal::BadBinding(format!("{field} is outside the u64 range")))
}

#[cfg(test)]
mod parse_decimal_tests {
    use super::{parse_decimal, OrgBindingRefusal};

    #[test]
    fn empty_decimal_is_refused_as_malformed_not_out_of_range() {
        assert_eq!(
            parse_decimal("", "iat"),
            Err(OrgBindingRefusal::BadBinding(
                "iat must be an unsigned decimal string".to_string()
            )),
            "an empty decimal is malformed, not out of range"
        );
        assert_eq!(parse_decimal("0", "iat"), Ok(0));
        assert_eq!(
            parse_decimal("18446744073709551616", "exp"),
            Err(OrgBindingRefusal::BadBinding(
                "exp is outside the u64 range".to_string()
            ))
        );
    }
}

fn validate_lower_hex(raw: &str, bytes: usize, field: &str) -> Result<(), OrgBindingRefusal> {
    if raw.len() != bytes * 2
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(OrgBindingRefusal::BadBinding(format!(
            "{field} must be lowercase hex of {bytes} bytes"
        )));
    }
    Ok(())
}

/// A generation-scoped result holder.  `NotRequired` is the compatibility state
/// for ordinary personal/local peers; callers admitting an org binding replace it
/// with an explicit allow or refusal before final installation.
#[derive(Debug, Clone, Default)]
pub struct OrgTransportGate {
    required: bool,
    generation: Option<u64>,
    result: Option<Result<OrgTransportAdmission, OrgBindingRefusal>>,
}

impl OrgTransportGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.generation = None;
        self.result = None;
    }

    pub fn set_required(&mut self, required: bool) {
        self.required = required;
        if !required {
            self.clear();
        }
    }

    pub fn required(&self) -> bool {
        self.required
    }

    pub fn start_generation(&mut self, generation: u64) {
        if self.generation != Some(generation) {
            self.clear();
        }
    }

    pub fn hold(
        &mut self,
        generation: u64,
        result: Result<OrgTransportAdmission, OrgBindingRefusal>,
    ) {
        self.generation = Some(generation);
        self.result = Some(result);
    }

    pub fn ready_for_session(&self) -> bool {
        !self.required || self.result.is_some()
    }

    pub fn consult(&self, generation: u64) -> Result<(), OrgBindingRefusal> {
        match (&self.generation, &self.result) {
            (None, None) if !self.required => Ok(()),
            (None, None) => Err(OrgBindingRefusal::BadBinding(
                "org transport predicate did not run for this session".to_string(),
            )),
            (Some(held_generation), Some(Ok(_))) if *held_generation == generation => Ok(()),
            (Some(held_generation), Some(Err(reason))) if *held_generation == generation => {
                Err(reason.clone())
            }
            _ => Err(OrgBindingRefusal::BadBinding(
                "transport admission result is not for this session generation".to_string(),
            )),
        }
    }

    pub fn is_admitted(&self, generation: u64) -> bool {
        self.consult(generation).is_ok()
    }
}

/// Build the member wire package without accepting a passthrough map.  That
/// construction is what makes forbidden service/grant fields unrepresentable.
///
/// Returns `None` for an entry that is not a live org member with a complete
/// membership identity. A consumer of these facts decides whether a caller
/// holds org authority by reading `verified_class`, so emitting `"member"` for
/// an entry whose org and account are absent would announce a locally-paired
/// peer as an org member carrying an empty org name — widening an org gate to
/// a peer that holds no membership at all, and failing open while appearing to
/// work. Defaulting those fields is safe only once the caller has established
/// that the session was admitted on the org axis, so the check lives here where
/// it cannot be forgotten rather than at each call site.
pub fn member_admission_facts(
    entry: &RosterEntry,
    peer_static: impl Into<String>,
    role: impl Into<String>,
    bundle_version: u64,
) -> Option<Value> {
    if !matches!(
        entry.provenance,
        Provenance::OrgGrant(OrgMembership::Member)
    ) {
        return None;
    }
    let (org, account, membership_epoch) = (
        entry.org.clone()?,
        entry.account.clone()?,
        entry.membership_epoch?,
    );
    Some(json!({
        "schema": ADMISSION_FACTS_SCHEMA,
        "verified_class": "member",
        "peer_static": peer_static.into(),
        "org": org,
        "account": account,
        "role": role.into(),
        "membership_epoch": membership_epoch,
        "device_epoch": entry.device_epoch,
        "bundle_version": bundle_version,
    }))
}

/// Build the shared-pipe service package.  Per-turn subject/grant data is A3
/// metadata and is intentionally not accepted by this function.
pub fn service_admission_facts(
    peer_static: impl Into<String>,
    org: impl Into<String>,
    service_principal_ulid: impl Into<String>,
) -> Value {
    json!({
        "schema": ADMISSION_FACTS_SCHEMA,
        "verified_class": "service",
        "peer_static": peer_static.into(),
        "org": org.into(),
        "service_principal_ulid": service_principal_ulid.into(),
    })
}

pub fn admission_facts_size(value: &Value) -> Result<usize, serde_json::Error> {
    serde_json::to_vec(value).map(|bytes| bytes.len())
}

pub fn admission_facts_depth(value: &Value) -> usize {
    match value {
        Value::Object(map) => 1 + map.values().map(admission_facts_depth).max().unwrap_or(0),
        Value::Array(items) => 1 + items.iter().map(admission_facts_depth).max().unwrap_or(0),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 0,
    }
}

pub fn assert_admission_facts_budget(value: &Value) -> Result<(), String> {
    let size = admission_facts_size(value).map_err(|error| error.to_string())?;
    if size > ADMISSION_FACTS_MAX_BYTES {
        return Err(format!("admission facts are {size} bytes, limit is 4096"));
    }
    let depth = admission_facts_depth(value);
    if depth > ADMISSION_FACTS_MAX_DEPTH {
        return Err(format!("admission facts depth is {depth}, limit is 3"));
    }
    Ok(())
}

/// Default maximum values used by the emit-side budget assertion and fixture.
pub fn maximal_member_admission_facts() -> Value {
    let entry = RosterEntry {
        provenance: Provenance::OrgGrant(OrgMembership::Member),
        roster_version: u64::MAX,
        device_epoch: u64::MAX,
        org: Some("7ZZZZZZZZZZZZZZZZZZZZZZZZZ".to_string()),
        account: Some("7ZZZZZZZZZZZZZZZZZZZZZZZZZ".to_string()),
        membership_epoch: Some(u64::MAX),
        grant_ref: Some("not-emitted".to_string()),
        session_assertion_anchor_ms: None,
        reenrollment_enrollment_id: None,
        resync_required: false,
        device_class: None,
    };
    member_admission_facts(
        &entry,
        "ff".repeat(32),
        "r".repeat(ADMISSION_FACTS_MAX_ROLE_BYTES),
        u64::MAX,
    )
    .expect("the fixture entry is a complete org member by construction")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey, Verifier};
    use serde_json::json;
    use std::sync::Arc;

    fn roster() -> RosterEntry {
        RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: 1,
            device_epoch: 3,
            org: Some("01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string()),
            account: Some("01ARZ3NDEKTSV4RRFFQ69G5FAW".to_string()),
            membership_epoch: Some(7),
            grant_ref: Some("grant".to_string()),
            session_assertion_anchor_ms: Some(1_000),
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
        }
    }

    #[test]
    fn pending_org_result_cannot_authorize_a_different_attempt() {
        let allow = OrgTransportAdmission {
            peer_static: "ab".repeat(32),
            org: "org".into(),
            service_principal_ulid: "service".into(),
            jwt_epoch: 9,
            member_device_record: None,
        };
        let mut gate = OrgTransportGate::new();
        gate.set_required(true);
        gate.clear();
        gate.hold(1, Ok(allow.clone()));
        gate.start_generation(2);
        assert!(
            gate.consult(2).is_err(),
            "abandoned attempt must not authorize a later generation"
        );
        gate.hold(3, Ok(allow));
        gate.start_generation(3);
        assert!(
            gate.consult(3).is_ok(),
            "matching fresh generation must admit"
        );
    }

    #[test]
    fn member_transport_refuses_a4_from_another_roster_account() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let vectors = root.join("test-vectors/rdv-wire");
        let key_doc: Value =
            serde_json::from_slice(&std::fs::read(vectors.join("device-record-key.json")).unwrap())
                .unwrap();
        let pin = fed_core::rdv::FedCloudKeyPin::new(
            key_doc["key_id"].as_str().unwrap(),
            key_doc["ed25519_pubkey_hex"].as_str().unwrap(),
        );
        let valid = std::fs::read_to_string(vectors.join("device-record.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|v| v["vector_id"] == "r1-a4-valid")
            .unwrap();
        let now_ms = valid["now_ms"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| valid["now_ms"].as_u64())
            .unwrap();
        let live_static = "11".repeat(32);
        let key = SigningKey::from_bytes(&[9; 32]);
        let mut binding = binding(&key);
        binding.x25519_static_hex = live_static.clone();
        binding.iat = (now_ms - 1_000).to_string();
        binding.exp = (now_ms + 1_000).to_string();
        binding.sig_hex = hex::encode(key.sign(&binding.payload_digest().unwrap()).to_bytes());
        let lookup = |_: &str, _: u64| {
            Ok(EnrolledServicePubkey {
                ed25519_pubkey_hex: hex::encode(key.verifying_key().to_bytes()),
                watermark: 9,
            })
        };
        let verifier = |_: &str| {
            let mut c = claims();
            c.iat_ms = now_ms - 1_000;
            c.exp_ms = now_ms + 1_000;
            Ok(c)
        };
        let admit = |account: Option<&str>| {
            let mut entry = roster();
            entry.account = account.map(str::to_string);
            verify_org_transport_binding(OrgTransportBindingInputs {
                live_session_static: &live_static,
                expected_org: binding.org.as_str(),
                service_principal_ulid: binding.service_principal_ulid.as_str(),
                binding: &binding,
                service_jwt: "jwt",
                bundle_epoch_watermark: 9,
                roster_entry: &entry,
                now_ms,
                enrolled_service_pubkey_lookup: &lookup,
                account_jwks_verifier: &verifier,
                member_a4: Some(A4AdmissionInputs {
                    envelope: &valid["envelope"],
                    fed_cloud_key: &pin,
                    expected_account_ulid: "acct-a4-valid",
                    recorded_epoch: None,
                    recorded_device_x25519: None,
                }),
            })
        };
        assert!(admit(Some("acct-a4-valid")).is_ok());
        assert!(
            matches!(
                admit(Some("account-A")),
                Err(OrgBindingRefusal::A4WrongAccount { .. })
            ),
            "A4 account must match the roster account"
        );
        assert!(
            admit(None).is_err(),
            "missing membership identity must fail closed"
        );
    }

    fn claims() -> ServiceJwtClaims {
        ServiceJwtClaims {
            alg: SERVICE_BINDING_ALG.to_string(),
            issuer: SERVICE_JWT_ISSUER.to_string(),
            audience: SERVICE_JWT_AUDIENCE.to_string(),
            typ: SERVICE_JWT_TYP.to_string(),
            class: SERVICE_JWT_CLASS.to_string(),
            org: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
            service_principal_ulid: "01ARZ3NDEKTSV4RRFFQ69G5FAX".to_string(),
            epoch: 9,
            iat_ms: 1_000,
            exp_ms: 2_000,
            exact_schema: true,
        }
    }

    fn binding(key: &SigningKey) -> ServiceTransportBinding {
        let mut binding = ServiceTransportBinding::new(
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "01ARZ3NDEKTSV4RRFFQ69G5FAX",
            "ab".repeat(32),
            1_000,
            2_000,
            "",
        );
        let digest = binding.payload_digest().unwrap();
        binding.sig_hex = hex::encode(key.sign(&digest).to_bytes());
        binding
    }

    #[test]
    fn service_binding_refuses_an_identity_r_signature() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let mut binding = binding(&key);
        let enrolled_key = hex::encode(key.verifying_key().to_bytes());
        verify_binding(&binding, &enrolled_key, 1_500).unwrap();

        // For this binding and seed [9; 32], choose R = identity and s = k*a,
        // where a is the clamped secret scalar and k = SHA512(R || A || digest)
        // reduced modulo the group order. The non-strict equation holds even
        // with a normal enrolled key, but strict verification must reject R.
        binding.sig_hex = concat!(
            "0100000000000000000000000000000000000000000000000000000000000000",
            "1de02f668ce0f0316304c7cd86896320a8d180aa9a257ceabd6895ba0e93df0d"
        )
        .into();
        let signature = Signature::from_slice(&hex::decode(&binding.sig_hex).unwrap()).unwrap();
        key.verifying_key()
            .verify(&binding.payload_digest().unwrap(), &signature)
            .expect("the identity-R fixture must pass non-strict verification");
        assert_eq!(
            verify_binding(&binding, &enrolled_key, 1_500),
            Err(OrgBindingRefusal::BadBinding(
                "binding signature refused".into()
            )),
            "a service binding with identity R must be refused"
        );
    }

    #[test]
    fn service_binding_requires_the_live_static() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let binding = binding(&key);
        let lookup = |_: &str, _: u64| {
            Ok(EnrolledServicePubkey {
                ed25519_pubkey_hex: hex::encode(key.verifying_key().to_bytes()),
                watermark: 9,
            })
        };
        let verifier = |_: &str| Ok(claims());
        let error = verify_org_transport_binding(OrgTransportBindingInputs {
            live_session_static: &"cd".repeat(32),
            expected_org: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            service_principal_ulid: "01ARZ3NDEKTSV4RRFFQ69G5FAX",
            binding: &binding,
            service_jwt: "compact-jws",
            bundle_epoch_watermark: 9,
            roster_entry: &roster(),
            now_ms: 1_100,
            enrolled_service_pubkey_lookup: &lookup,
            account_jwks_verifier: &verifier,
            member_a4: None,
        })
        .unwrap_err();
        assert!(matches!(
            error,
            OrgBindingRefusal::WrongSessionStatic { .. }
        ));
    }

    /// Drive the A4 branch of `verify_org_transport_binding`, which no test had
    /// ever executed.
    ///
    /// Every other test in this file passes `member_a4: None`, so the entire
    /// `if let Some(a4)` arm was unexecuted: the account check, the
    /// session-static binding, and all three device-epoch arms. Effect-deletion
    /// found it -- neutering the session-static comparison left the whole suite
    /// green.
    ///
    /// The session-static binding is the one that matters. It refuses an A4
    /// record for one device presented as authority for a DIFFERENT device's
    /// session, and it is stronger than comparing against a caller-supplied
    /// expectation because the live session key cannot be chosen by whoever
    /// presents the record.
    ///
    /// Uses the VENDORED signed envelope rather than re-signing one here. Per
    /// `device-record-key.json`: re-signing preserves field values while
    /// silently dropping the cross-implementation signature check, which is the
    /// property the vendored vectors exist to hold.
    #[test]
    fn a4_binds_the_record_to_the_live_session_and_account() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        let vectors = root.join("test-vectors/rdv-wire");
        let key_doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(vectors.join("device-record-key.json"))
                .expect("vendored A4 verification key"),
        )
        .expect("key document parses");
        let pin = fed_core::rdv::FedCloudKeyPin::new(
            key_doc["key_id"].as_str().expect("key_id"),
            key_doc["ed25519_pubkey_hex"]
                .as_str()
                .expect("ed25519_pubkey_hex"),
        );
        let valid = std::fs::read_to_string(vectors.join("device-record.jsonl"))
            .expect("vendored A4 vectors")
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("vector parses"))
            .find(|vector| vector["vector_id"] == "r1-a4-valid")
            .expect("the valid A4 vector");
        let envelope = valid["envelope"].clone();
        let now_ms = valid["now_ms"]
            .as_str()
            .and_then(|value| value.parse::<u64>().ok())
            .or_else(|| valid["now_ms"].as_u64())
            .expect("vector now_ms");
        let account = "acct-a4-valid";
        let device_static = "11".repeat(32);

        // The service binding and JWT must be valid across the vector's clock, or
        // the A4 branch is never reached and every assertion below would be
        // measuring the wrong refusal.
        // The binding carries the session static too, so it must be rebuilt for
        // whichever live key a case uses. Reusing one binding meant the OUTER
        // session-static check refused first and the A4 comparison was never
        // reached -- the shadowing this sweep keeps finding, reproduced here on
        // the first run and caught by the assertion message naming its guard.
        let key = SigningKey::from_bytes(&[9; 32]);
        let sign_binding = |live_static: &str| {
            let mut binding = ServiceTransportBinding::new(
                "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "01ARZ3NDEKTSV4RRFFQ69G5FAX",
                live_static.to_string(),
                now_ms - 1_000,
                now_ms + 1_000,
                "",
            );
            let digest = binding.payload_digest().unwrap();
            binding.sig_hex = hex::encode(key.sign(&digest).to_bytes());
            binding
        };
        let lookup = |_: &str, _: u64| {
            Ok(EnrolledServicePubkey {
                ed25519_pubkey_hex: hex::encode(key.verifying_key().to_bytes()),
                watermark: 9,
            })
        };
        let verifier = |_: &str| {
            let mut claims = claims();
            claims.iat_ms = now_ms - 1_000;
            claims.exp_ms = now_ms + 1_000;
            Ok(claims)
        };

        let admit = |expected_account: &str,
                     live_static: &str,
                     recorded_epoch: Option<u64>,
                     recorded_device: Option<&str>| {
            let binding = sign_binding(live_static);
            verify_org_transport_binding(OrgTransportBindingInputs {
                live_session_static: live_static,
                expected_org: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                service_principal_ulid: "01ARZ3NDEKTSV4RRFFQ69G5FAX",
                binding: &binding,
                service_jwt: "compact-jws",
                bundle_epoch_watermark: 9,
                roster_entry: &RosterEntry {
                    account: Some(account.into()),
                    ..roster()
                },
                now_ms,
                enrolled_service_pubkey_lookup: &lookup,
                account_jwks_verifier: &verifier,
                member_a4: Some(A4AdmissionInputs {
                    envelope: &envelope,
                    fed_cloud_key: &pin,
                    expected_account_ulid: expected_account,
                    recorded_epoch,
                    recorded_device_x25519: recorded_device,
                }),
            })
        };

        // POSITIVE CONTROL. Without it every refusal below is satisfied by a
        // branch that refuses everything -- which, on a gate that has never run,
        // is the likelier failure than a missing check.
        let admitted = admit(account, &device_static, None, None)
            .expect("a matching account, device and fresh epoch must admit");
        assert!(
            admitted.member_device_record.is_some(),
            "admission must carry the verified device record forward"
        );

        // The session-static binding: the SAME valid record, presented on a
        // session whose static key belongs to a different device.
        assert!(
            matches!(
                admit(account, &"22".repeat(32), None, None),
                Err(OrgBindingRefusal::A4WrongSessionStatic { .. })
            ),
            "an A4 record must not authorize a session whose static key belongs to \
             another device"
        );

        // The account binding, independent of the session key.
        assert!(
            matches!(
                admit("acct-somebody-else", &device_static, None, None),
                Err(OrgBindingRefusal::A4WrongAccount { .. })
            ),
            "an A4 record must not authorize a session for another account"
        );

        // Device-epoch freshness: a recorded epoch ABOVE the record's is stale
        // evidence and must not admit.
        assert!(
            matches!(
                admit(account, &device_static, Some(9_999), Some(&device_static)),
                Err(OrgBindingRefusal::DeviceEpochStale)
            ),
            "an A4 record older than the recorded device epoch must be refused as stale"
        );

        // Equal epoch with a conflicting device identity is a producer conflict,
        // distinct from staleness.
        assert!(
            matches!(
                admit(account, &device_static, Some(7), Some(&"33".repeat(32))),
                Err(OrgBindingRefusal::DeviceEpochConflict)
            ),
            "an equal epoch naming a different device must be refused as a conflict"
        );
    }

    #[test]
    fn jwt_alone_cannot_admit_when_binding_signature_is_bad() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let mut binding = binding(&key);
        binding.sig_hex = "00".repeat(64);
        let lookup = |_: &str, _: u64| {
            Ok(EnrolledServicePubkey {
                ed25519_pubkey_hex: hex::encode(key.verifying_key().to_bytes()),
                watermark: 9,
            })
        };
        let jwt_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&jwt_calls);
        let verifier = move |_: &str| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(claims())
        };
        let result = verify_org_transport_binding(OrgTransportBindingInputs {
            live_session_static: &"ab".repeat(32),
            expected_org: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            service_principal_ulid: "01ARZ3NDEKTSV4RRFFQ69G5FAX",
            binding: &binding,
            service_jwt: "compact-jws",
            bundle_epoch_watermark: 9,
            roster_entry: &roster(),
            now_ms: 1_100,
            enrolled_service_pubkey_lookup: &lookup,
            account_jwks_verifier: &verifier,
            member_a4: None,
        });
        assert!(matches!(result, Err(OrgBindingRefusal::BadBinding(_))));
        assert_eq!(jwt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn unavailable_pubkey_seam_is_fail_closed_before_jwt() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let binding = binding(&key);
        let lookup = |_: &str, _: u64| Err(ServicePubkeyLookupError::Unavailable);
        let verifier = |_: &str| Ok(claims());
        let result = verify_org_transport_binding(OrgTransportBindingInputs {
            live_session_static: &"ab".repeat(32),
            expected_org: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            service_principal_ulid: "01ARZ3NDEKTSV4RRFFQ69G5FAX",
            binding: &binding,
            service_jwt: "compact-jws",
            bundle_epoch_watermark: 9,
            roster_entry: &roster(),
            now_ms: 1_100,
            enrolled_service_pubkey_lookup: &lookup,
            account_jwks_verifier: &verifier,
            member_a4: None,
        });
        assert_eq!(result, Err(OrgBindingRefusal::PubkeySeamUnavailable));
    }

    /// A locally-paired peer must not be describable as an org member. The
    /// builder previously defaulted the absent org and account to empty
    /// strings, so wiring it to the serving path would have announced any
    /// locally-paired peer as `verified_class: "member"` with an empty org —
    /// admitting it to an org gate that reads that field. Each arm below is a
    /// separate way to arrive at that fact, so a future refactor cannot restore
    /// the default for one of them unnoticed.
    #[test]
    fn member_facts_are_unrepresentable_for_a_non_member() {
        let local = RosterEntry {
            provenance: Provenance::Local(crate::roster::LocalTrust::Verified),
            org: None,
            account: None,
            membership_epoch: None,
            ..roster()
        };
        assert!(
            member_admission_facts(&local, "ab".repeat(32), "owner", 11).is_none(),
            "a locally-paired peer must not be describable as an org member"
        );

        for suspended in [
            OrgMembership::Suspended,
            OrgMembership::Tombstoned,
            OrgMembership::Dissolved,
        ] {
            let entry = RosterEntry {
                provenance: Provenance::OrgGrant(suspended),
                ..roster()
            };
            assert!(
                member_admission_facts(&entry, "ab".repeat(32), "owner", 11).is_none(),
                "a fenced org membership must not emit member facts: {suspended:?}"
            );
        }

        // A Member provenance with an incomplete identity is the subtler case:
        // the class would be right and the identity blank.
        for incomplete in [
            RosterEntry {
                org: None,
                ..roster()
            },
            RosterEntry {
                account: None,
                ..roster()
            },
            RosterEntry {
                membership_epoch: None,
                ..roster()
            },
        ] {
            assert!(
                member_admission_facts(&incomplete, "ab".repeat(32), "owner", 11).is_none(),
                "an incomplete membership identity must not be defaulted into facts"
            );
        }
    }

    #[test]
    fn builders_have_exact_security_field_sets() {
        let member = member_admission_facts(&roster(), "ab".repeat(32), "owner", 11)
            .expect("the fixture entry is a complete org member");
        let member_keys = member
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            member_keys,
            vec![
                "account",
                "bundle_version",
                "device_epoch",
                "membership_epoch",
                "org",
                "peer_static",
                "role",
                "schema",
                "verified_class",
            ]
        );
        for forbidden in ["grant_id", "grant_ref", "service_principal_ulid", "subject"] {
            assert!(!member.get(forbidden).is_some());
        }

        let service = service_admission_facts("ab".repeat(32), "org", "service");
        for forbidden in [
            "account",
            "subject",
            "role",
            "membership_epoch",
            "grant_id",
            "grant_ref",
        ] {
            assert!(!service.get(forbidden).is_some());
        }
    }

    #[test]
    fn maximal_emit_package_stays_inside_subc_budget() {
        let package = maximal_member_admission_facts();
        assert_admission_facts_budget(&package).unwrap();
        assert!(admission_facts_depth(&package) <= ADMISSION_FACTS_MAX_DEPTH);
        assert_eq!(
            admission_facts_size(&package).unwrap(),
            ADMISSION_FACTS_MAX_BYTES
        );
    }

    #[test]
    fn gate_is_generation_scoped_and_fail_closed() {
        let mut gate = OrgTransportGate::new();
        assert!(gate.consult(1).is_ok());
        gate.set_required(true);
        assert!(matches!(
            gate.consult(1),
            Err(OrgBindingRefusal::BadBinding(_))
        ));
        gate.hold(7, Err(OrgBindingRefusal::PubkeySeamUnavailable));
        gate.start_generation(7);
        assert_eq!(
            gate.consult(6),
            Err(OrgBindingRefusal::BadBinding(
                "transport admission result is not for this session generation".to_string()
            ))
        );
        assert_eq!(
            gate.consult(7),
            Err(OrgBindingRefusal::PubkeySeamUnavailable)
        );
        gate.set_required(false);
        assert!(gate.consult(7).is_ok());
    }

    #[test]
    fn service_package_has_no_nested_containers() {
        let package = service_admission_facts("ab".repeat(32), "org", "service");
        assert_eq!(admission_facts_depth(&package), 1);
        assert_eq!(package["schema"], json!(1));
    }

    #[test]
    fn emit_fixture_trio_has_exact_fields_and_pinned_lengths() {
        #[derive(Deserialize)]
        struct Fixture {
            corpus_id: String,
            package: Value,
            required_fields: Vec<String>,
            forbidden_fields: Vec<String>,
            expected_byte_length: Option<usize>,
            manifest_note: Option<String>,
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        let source =
            std::fs::read_to_string(root.join("test-vectors/rdv-wire/admission-facts.jsonl"))
                .expect("admission-facts fixture");
        let fixtures = source
            .lines()
            .map(|line| serde_json::from_str::<Fixture>(line).expect("valid admission fixture"))
            .collect::<Vec<_>>();
        assert_eq!(fixtures.len(), 3);
        assert!(fixtures.iter().any(|fixture| {
            fixture.corpus_id == "r1-fed-emit-unknown-field-tolerance-half"
                && fixture
                    .manifest_note
                    .as_deref()
                    .is_some_and(|note| note.contains("ignores additive unknown fields"))
        }));

        for fixture in fixtures {
            let object = fixture.package.as_object().expect("package object");
            let actual = object
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            let required = fixture
                .required_fields
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(actual, required, "{} required fields", fixture.corpus_id);
            for forbidden in fixture.forbidden_fields {
                assert!(
                    !object.contains_key(&forbidden),
                    "{} emitted forbidden field {forbidden}",
                    fixture.corpus_id
                );
            }
            if let Some(expected) = fixture.expected_byte_length {
                assert_eq!(
                    serde_json::to_vec(&fixture.package).unwrap().len(),
                    expected
                );
            }
            assert_admission_facts_budget(&fixture.package).unwrap();
        }
    }
}
