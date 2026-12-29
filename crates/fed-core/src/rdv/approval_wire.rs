//! Closed device-approval views shared by HTTP responses and signed control notices.
//!
//! Times are server decimal strings. Clients reconstruct proof bytes, but the
//! service, not the computer's wall clock, decides expiry and challenge spend.

use serde::{Deserialize, Serialize};

use super::approval_key::P256PublicKey;
use super::device_approval as bytes;
use super::{AccountSigningKeyPin, DecimalString, EnrollmentResponse, RawSignedEnvelope};

/// The replaced device a replacement enrollment retires.
///
/// The object carries no roster and no public keys: the roster of the enclosing
/// view or challenge selects the `device_id` grammar, so a predecessor never
/// names its own roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PredecessorView {
    pub device_id: String,
    pub approval_generation: String,
    pub approval_fingerprint: String,
}

fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// The account machine key of a computer pair (`roster: "pair"`).
///
/// Present exactly on pair views and on challenges whose target roster is `pair`, and absent
/// everywhere else, so every key the pair's code covers is on the card that shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairMachine {
    pub key_id: String,
    pub ed25519_pubkey_hex: String,
}

fn present_machine<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<PairMachine>, D::Error> {
    PairMachine::deserialize(d).map(Some)
}

fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

/// A request ends as `cancelled`. A service can also call it `removed`, when the device was
/// approved and removed again before it collected its sign-in. For every reader that is the
/// same end.
fn request_state<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let state = String::deserialize(d)?;
    Ok(if state == "removed" {
        "cancelled".into()
    } else {
        state
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentView {
    pub enrollment_id: String,
    pub account: String,
    pub roster: String,
    pub device_id: String,
    pub fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub x25519_pubkey_hex: Option<String>,
    pub device_name: String,
    pub platform: String,
    pub signin_method: String,
    pub created_at_ms: String,
    pub activate_after_ms: String,
    #[serde(deserialize_with = "request_state")]
    pub state: String,
    pub state_version: String,
    pub installation_acknowledged: bool,
    pub access_ready: bool,
    #[serde(deserialize_with = "nullable")]
    pub automatic_hold: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub predecessor: Option<PredecessorView>,
    #[serde(deserialize_with = "nullable")]
    pub projection_failure: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_machine"
    )]
    pub machine: Option<PairMachine>,
}

/// Read a view that a program saved for itself. It has the shape of a service's answer, but a
/// member that this version doesn't know is ignored: a newer version may have saved it, and
/// going back to this one must not make the saved request unreadable.
pub fn saved_enrollment_view<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<EnrollmentView, D::Error> {
    SavedEnrollment::deserialize(d)
}

// The compiler checks that these list every field of the types they stand for.
#[derive(Deserialize)]
#[serde(remote = "EnrollmentView")]
struct SavedEnrollment {
    enrollment_id: String,
    account: String,
    roster: String,
    device_id: String,
    fingerprint: String,
    ed25519_pubkey_hex: String,
    #[serde(default)]
    x25519_pubkey_hex: Option<String>,
    device_name: String,
    platform: String,
    signin_method: String,
    created_at_ms: String,
    activate_after_ms: String,
    #[serde(deserialize_with = "request_state")]
    state: String,
    state_version: String,
    installation_acknowledged: bool,
    access_ready: bool,
    #[serde(deserialize_with = "nullable")]
    automatic_hold: Option<String>,
    #[serde(deserialize_with = "saved_predecessor")]
    predecessor: Option<PredecessorView>,
    #[serde(deserialize_with = "nullable")]
    projection_failure: Option<String>,
    #[serde(default, deserialize_with = "saved_machine")]
    machine: Option<PairMachine>,
}

#[derive(Deserialize)]
#[serde(remote = "PredecessorView")]
struct SavedPredecessor {
    device_id: String,
    approval_generation: String,
    approval_fingerprint: String,
}

fn saved_predecessor<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<PredecessorView>, D::Error> {
    #[derive(Deserialize)]
    struct Saved(#[serde(with = "SavedPredecessor")] PredecessorView);
    Ok(Option::<Saved>::deserialize(d)?.map(|saved| saved.0))
}

#[derive(Deserialize)]
#[serde(remote = "PairMachine")]
struct SavedMachine {
    key_id: String,
    ed25519_pubkey_hex: String,
}

fn saved_machine<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<PairMachine>, D::Error> {
    SavedMachine::deserialize(d).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveEnrollment {
    pub enrollment_id: String,
    pub device_token: String,
    pub token_expires_at_ms: DecimalString,
    pub account_signing_key: AccountSigningKeyPin,
    pub registry_snapshot: RawSignedEnvelope,
}

impl ActiveEnrollment {
    pub fn into_credential_response(self) -> EnrollmentResponse {
        EnrollmentResponse {
            device_token: self.device_token,
            token_expires_at_ms: self.token_expires_at_ms,
            account_signing_key: self.account_signing_key,
            registry_snapshot: self.registry_snapshot,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase", deny_unknown_fields)]
pub enum EnrollmentSuccess {
    Active(ActiveEnrollment),
    Pending {
        enrollment: Box<EnrollmentView>,
        enrollment_token: String,
        retry_after_s: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentStatus {
    pub enrollment: EnrollmentView,
    pub retry_after_s: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentResult {
    pub enrollment: EnrollmentView,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    pub enrollments: Vec<EnrollmentView>,
    #[serde(deserialize_with = "nullable")]
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshedToken {
    pub enrollment_token: String,
    pub expires_at_ms: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PossessionChallenge {
    pub purpose: String,
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at_ms: String,
    pub account: String,
    pub lifecycle_generation: String,
    pub enrollment_id: String,
    pub enrollment_version: String,
    pub target_approval_generation: String,
    pub owner_generation: String,
    pub target_roster: String,
    pub target_device_id: String,
    pub target_approval_fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub x25519_pubkey_hex: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_machine"
    )]
    pub machine: Option<PairMachine>,
    pub transcript: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at_ms: String,
    pub account: String,
    pub lifecycle_generation: String,
    pub enrollment_id: String,
    pub enrollment_version: String,
    pub action: String,
    pub target_roster: String,
    pub target_device_id: String,
    pub target_approval_fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub x25519_pubkey_hex: Option<String>,
    pub approver_roster: String,
    pub approver_device_id: String,
    pub approver_generation: String,
    pub actor_key_id: String,
    #[serde(deserialize_with = "nullable")]
    pub predecessor: Option<PredecessorView>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_machine"
    )]
    pub machine: Option<PairMachine>,
    pub transcript: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalView {
    pub removal_id: String,
    pub account: String,
    pub target_roster: String,
    pub target_device_id: String,
    pub target_approval_generation: String,
    pub target_approval_fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub x25519_pubkey_hex: Option<String>,
    pub kind: String,
    pub device_name: String,
    pub platform: String,
    pub signin_method: String,
    pub created_at_ms: String,
    pub execute_after_ms: String,
    pub state: String,
    pub state_version: String,
    #[serde(deserialize_with = "nullable")]
    pub automatic_hold: Option<String>,
    pub owner_fenced: bool,
    pub external_cleanup_pending: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removals {
    pub removals: Vec<RemovalView>,
    #[serde(deserialize_with = "nullable")]
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalResult {
    pub removal: RemovalView,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeView {
    pub merge_id: String,
    pub primary_account: String,
    pub primary_lifecycle_generation: String,
    pub secondary_account: String,
    pub secondary_lifecycle_generation: String,
    pub state: String,
    pub state_version: String,
    pub created_at_ms: String,
    pub execute_after_ms: String,
    #[serde(deserialize_with = "nullable")]
    pub automatic_hold: Option<String>,
    pub owner_fenced: bool,
    pub external_cleanup_pending: bool,
}

impl MergeView {
    pub fn validate(&self) -> Result<(), String> {
        parse::<bytes::Ulid>(&self.merge_id)?;
        parse::<bytes::Ulid>(&self.primary_account)?;
        parse::<bytes::Ulid>(&self.secondary_account)?;
        parse::<bytes::Decimal>(&self.primary_lifecycle_generation)?;
        parse::<bytes::Decimal>(&self.secondary_lifecycle_generation)?;
        parse::<bytes::PositiveDecimal>(&self.state_version)?;
        parse::<bytes::Decimal>(&self.created_at_ms)?;
        parse::<bytes::Decimal>(&self.execute_after_ms)?;
        require(matches!(
            self.state.as_str(),
            "pending" | "cancelled" | "closing" | "merged"
        ))?;
        automatic_hold(self.automatic_hold.as_deref())
    }

    /// Whether this account is one of the two. Either one may see the merge and stop it.
    pub fn involves(&self, account: &str) -> bool {
        self.lifecycle_generation_of(account).is_some()
    }

    fn lifecycle_generation_of(&self, account: &str) -> Option<&str> {
        if account == self.primary_account {
            Some(&self.primary_lifecycle_generation)
        } else if account == self.secondary_account {
            Some(&self.secondary_lifecycle_generation)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeResult {
    pub merge: MergeView,
}

/// What the service asks a device to sign that wants to stop a merge. Stopping it is the only
/// answer there is, so there is no `action` here as in the other challenges.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at_ms: String,
    pub merge_id: String,
    pub merge_version: String,
    pub primary_account: String,
    pub primary_lifecycle_generation: String,
    pub secondary_account: String,
    pub secondary_lifecycle_generation: String,
    pub actor_account: String,
    pub actor_roster: String,
    pub actor_device_id: String,
    pub actor_approval_generation: String,
    pub actor_key_id: String,
    pub transcript: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at_ms: String,
    pub account: String,
    pub lifecycle_generation: String,
    pub removal_id: String,
    pub removal_version: String,
    pub action: String,
    pub kind: String,
    pub target_roster: String,
    pub target_device_id: String,
    pub target_approval_generation: String,
    pub target_approval_fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub x25519_pubkey_hex: Option<String>,
    pub actor_roster: String,
    pub actor_device_id: String,
    pub actor_approval_generation: String,
    pub actor_key_id: String,
    pub transcript: String,
}

/// The nine members from which a phone rebuilds both lines of its approval-key registration.
/// The service sends no transcript here, so there is nothing of its own to sign by mistake.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationChallenge {
    pub account: String,
    pub lifecycle_generation: String,
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at_ms: String,
    pub device_id: String,
    pub approval_generation: String,
    pub phone_key_id: String,
    pub p256_pubkey_hex: String,
}

/// A phone's registered approval key: the service's reply to a registration, and what the
/// phone keeps to answer cards. The key counts for this account, device and approval
/// generation only; a phone that is enrolled again registers a key again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhoneRegistration {
    pub account: String,
    pub lifecycle_generation: String,
    pub device_id: String,
    pub approval_generation: String,
    pub phone_key_id: String,
    pub p256_pubkey_hex: String,
}

/// The two lines a phone signs to register its approval key.
pub struct RegistrationTranscripts {
    /// Signed by the phone's Ed25519 device key.
    pub device: bytes::Transcript,
    /// Signed by the P-256 approval key.
    pub approval_key: bytes::Transcript,
}

impl RegistrationChallenge {
    /// Checks that the challenge names this account, this device and this new key, and builds
    /// both lines.
    pub fn build(
        &self,
        account: &str,
        device_id: &str,
        key: &P256PublicKey,
    ) -> Result<RegistrationTranscripts, String> {
        require(
            self.account == account
                && self.device_id == device_id
                && self.p256_pubkey_hex == key.to_hex(),
        )?;
        let registration = bytes::PhoneKeyRegistration {
            account: parse(&self.account)?,
            lifecycle_generation: parse(&self.lifecycle_generation)?,
            device: parse(&self.device_id)?,
            approval_generation: parse(&self.approval_generation)?,
            phone_key_id: parse(&self.phone_key_id)?,
            key: key.clone(),
            challenge: challenge(&self.challenge_id, &self.nonce, &self.expires_at_ms)?,
        };
        Ok(RegistrationTranscripts {
            device: registration.build(bytes::PhoneKeyProof::Device),
            approval_key: registration.build(bytes::PhoneKeyProof::ApprovalKey),
        })
    }

    /// What the service must answer once it has registered the key of this challenge.
    pub fn registration(&self) -> PhoneRegistration {
        PhoneRegistration {
            account: self.account.clone(),
            lifecycle_generation: self.lifecycle_generation.clone(),
            device_id: self.device_id.clone(),
            approval_generation: self.approval_generation.clone(),
            phone_key_id: self.phone_key_id.clone(),
            p256_pubkey_hex: self.p256_pubkey_hex.clone(),
        }
    }
}

impl PhoneRegistration {
    /// Checks every member and returns the key that must have made the phone's signatures.
    pub fn validate(&self) -> Result<P256PublicKey, String> {
        parse::<bytes::Ulid>(&self.account)?;
        parse::<bytes::Decimal>(&self.lifecycle_generation)?;
        parse::<bytes::X25519PublicKey>(&self.device_id)?;
        parse::<bytes::PositiveDecimal>(&self.approval_generation)?;
        parse::<bytes::Ulid>(&self.phone_key_id)?;
        parse(&self.p256_pubkey_hex)
    }
}

/// Recomputes a single-roster target's approval fingerprint and display code from its full
/// keys. A `pair` target needs its machine key too: use [`target_fingerprint_code`].
pub fn fingerprint_code(
    roster: &str,
    device_id: &str,
    ed: &str,
    x: Option<&str>,
) -> Result<(String, String), String> {
    target_fingerprint_code(roster, device_id, ed, x, None)
}

/// Recomputes a target's approval fingerprint and display code from its full keys.
///
/// `machine` is the pair's account machine key: required for `pair` and refused for every
/// other roster, so a card can never show fewer keys than its code covers.
pub fn target_fingerprint_code(
    roster: &str,
    device_id: &str,
    ed: &str,
    x: Option<&str>,
    machine: Option<&PairMachine>,
) -> Result<(String, String), String> {
    let ed25519 = ed.parse().map_err(|e: bytes::Error| e.to_string())?;
    match (roster, x, machine) {
        ("pair", Some(x), Some(machine)) if x == device_id => {
            parse::<bytes::Ulid>(&machine.key_id)?;
            let f = bytes::PairApprovalFingerprint::new(
                parse(&machine.ed25519_pubkey_hex)?,
                parse(x)?,
                ed25519,
            )
            .map_err(|e| e.to_string())?;
            Ok((f.approval_fingerprint_hex(), f.code()))
        }
        ("rendezvous", Some(x), None) if x == device_id => {
            let f = bytes::ApprovalFingerprint {
                x25519: x.parse().map_err(|e: bytes::Error| e.to_string())?,
                ed25519,
            };
            Ok((f.approval_fingerprint_hex(), f.code()))
        }
        ("machine", None, None) => {
            device_id
                .parse::<bytes::Ulid>()
                .map_err(|e| e.to_string())?;
            let f = bytes::MachineApprovalFingerprint { ed25519 };
            Ok((f.approval_fingerprint_hex(), f.code()))
        }
        _ => Err("target roster, id and full keys disagree".into()),
    }
}

pub fn checked_code(
    roster: &str,
    id: &str,
    ed: &str,
    x: Option<&str>,
    machine: Option<&PairMachine>,
    fingerprint: &str,
) -> Result<String, String> {
    let (actual, code) = target_fingerprint_code(roster, id, ed, x, machine)?;
    if actual != fingerprint {
        return Err("approval fingerprint does not match full target keys".into());
    }
    Ok(code)
}

fn parse<T: std::str::FromStr<Err = bytes::Error>>(s: &str) -> Result<T, String> {
    s.parse().map_err(|e: bytes::Error| e.to_string())
}

fn require(ok: bool) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err("challenge or view context does not match the requested card".into())
    }
}

fn display_fields(
    name: &str,
    platform: &str,
    method: &str,
    hold: Option<&str>,
) -> Result<(), String> {
    require(!name.is_empty() && name.len() <= 256 && !platform.is_empty() && platform.len() <= 64)?;
    require(matches!(
        method,
        "email" | "github" | "passkey" | "apple" | "google" | "legacy_unknown"
    ))?;
    automatic_hold(hold)
}

fn automatic_hold(hold: Option<&str>) -> Result<(), String> {
    require(matches!(
        hold,
        None | Some(
            "coverage_incomplete"
                | "security_email_unavailable"
                | "recipient_unusable"
                | "capacity_unavailable"
        )
    ))
}

impl PredecessorView {
    /// Checks the three fields against `roster`, the roster of the view or
    /// challenge that carries this object. Only the device-id grammar depends on
    /// it; the generation and fingerprint grammars do not.
    pub fn validate(&self, roster: &str) -> Result<(), String> {
        parse::<bytes::Roster>(roster)?;
        bytes::DeviceId::parse(parse(roster)?, &self.device_id).map_err(|e| e.to_string())?;
        parse::<bytes::PositiveDecimal>(&self.approval_generation)?;
        parse::<bytes::Hex32>(&self.approval_fingerprint)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Returns the typed predecessor used to build transcript A. Its `roster`
    /// must be the target roster, so transcript A's own cross-roster check also
    /// covers a predecessor paired with the wrong enclosing roster.
    pub fn builder(&self, roster: &str) -> Result<bytes::Predecessor, String> {
        self.validate(roster)?;
        bytes::Predecessor::parse(
            parse(roster)?,
            &self.device_id,
            &self.approval_generation,
            &self.approval_fingerprint,
        )
        .map_err(|e| e.to_string())
    }
}

impl EnrollmentView {
    pub fn validate(&self) -> Result<String, String> {
        parse::<bytes::Ulid>(&self.enrollment_id)?;
        parse::<bytes::Ulid>(&self.account)?;
        parse::<bytes::PositiveDecimal>(&self.state_version)?;
        parse::<bytes::Decimal>(&self.created_at_ms)?;
        parse::<bytes::Decimal>(&self.activate_after_ms)?;
        display_fields(
            &self.device_name,
            &self.platform,
            &self.signin_method,
            self.automatic_hold.as_deref(),
        )?;
        require(matches!(
            self.state.as_str(),
            "pending" | "active" | "cancelled"
        ))?;
        require(matches!(
            self.projection_failure.as_deref(),
            None | Some(
                "enroll_limit" | "backlog_capacity" | "replacement_conflict" | "invalid_projection"
            )
        ))?;
        if let Some(p) = &self.predecessor {
            // A computer pair only adds a computer, so it never names a predecessor.
            require(self.roster != "pair")?;
            p.validate(&self.roster)?;
        }
        checked_code(
            &self.roster,
            &self.device_id,
            &self.ed25519_pubkey_hex,
            self.x25519_pubkey_hex.as_deref(),
            self.machine.as_ref(),
            &self.fingerprint,
        )
    }

    /// Whether this card adds a whole computer (its account machine key and its Connected
    /// Devices keys) rather than one device of one roster.
    pub fn is_computer_pair(&self) -> bool {
        self.roster == "pair"
    }
}

fn challenge(id: &str, nonce: &str, expires: &str) -> Result<bytes::Challenge, String> {
    Ok(bytes::Challenge {
        id: parse(id)?,
        nonce: parse(nonce)?,
        expires_at_ms: parse(expires)?,
    })
}

fn checked_transcript(t: bytes::Transcript, supplied: &str) -> Result<bytes::Transcript, String> {
    require(t.as_str() == supplied)?;
    Ok(t)
}

impl PossessionChallenge {
    pub fn build(&self, view: &EnrollmentView, purpose: &str) -> Result<bytes::Transcript, String> {
        view.validate()?;
        // Status reads reject an expired bearer. The enrollment's server-side
        // version may have advanced while the computer was offline, so refresh
        // accepts that version after checking the enrollment identity and keys.
        require(
            self.purpose == purpose
                && self.account == view.account
                && self.enrollment_id == view.enrollment_id
                && (purpose == "refresh" || self.enrollment_version == view.state_version)
                && self.target_roster == view.roster
                && self.target_device_id == view.device_id
                && self.target_approval_fingerprint == view.fingerprint
                && self.ed25519_pubkey_hex == view.ed25519_pubkey_hex
                && self.x25519_pubkey_hex == view.x25519_pubkey_hex
                && self.machine == view.machine,
        )?;
        let purpose = match purpose {
            "collect" => bytes::PossessionPurpose::Collect,
            "refresh" => bytes::PossessionPurpose::Refresh,
            "withdraw" => bytes::PossessionPurpose::Withdraw,
            _ => return Err("invalid possession purpose".into()),
        };
        checked_transcript(
            bytes::Possession {
                account: parse(&self.account)?,
                lifecycle_generation: parse(&self.lifecycle_generation)?,
                enrollment_id: parse(&self.enrollment_id)?,
                enrollment_version: parse(&self.enrollment_version)?,
                target_approval_generation: parse(&self.target_approval_generation)?,
                owner_generation: parse(&self.owner_generation)?,
                target_approval_fingerprint: parse(&self.target_approval_fingerprint)?,
                challenge: challenge(&self.challenge_id, &self.nonce, &self.expires_at_ms)?,
            }
            .build(purpose),
            &self.transcript,
        )
    }
}

impl ActionChallenge {
    pub fn build(
        &self,
        view: &EnrollmentView,
        action: &str,
        actor: &str,
    ) -> Result<bytes::Transcript, String> {
        self.build_with_key(view, action, actor, "-")
    }

    /// The same checks for a phone, whose registered approval key signs. The challenge must
    /// also name the lifecycle, approval generation and key id of that registration.
    pub fn build_for_phone(
        &self,
        view: &EnrollmentView,
        action: &str,
        phone: &PhoneRegistration,
    ) -> Result<bytes::Transcript, String> {
        phone.validate()?;
        require(
            self.account == phone.account
                && self.lifecycle_generation == phone.lifecycle_generation
                && self.approver_generation == phone.approval_generation,
        )?;
        self.build_with_key(view, action, &phone.device_id, &phone.phone_key_id)
    }

    fn build_with_key(
        &self,
        view: &EnrollmentView,
        action: &str,
        actor: &str,
        actor_key_id: &str,
    ) -> Result<bytes::Transcript, String> {
        view.validate()?;
        require(
            self.action == action
                && self.account == view.account
                && self.enrollment_id == view.enrollment_id
                && self.enrollment_version == view.state_version
                && self.target_roster == view.roster
                && self.target_device_id == view.device_id
                && self.target_approval_fingerprint == view.fingerprint
                && self.ed25519_pubkey_hex == view.ed25519_pubkey_hex
                && self.x25519_pubkey_hex == view.x25519_pubkey_hex
                && self.machine == view.machine
                && self.predecessor == view.predecessor
                && self.approver_roster == "rendezvous"
                && self.approver_device_id == actor
                && self.actor_key_id == actor_key_id,
        )?;
        let action = match action {
            "approve" => bytes::ApprovalAction::Approve,
            "cancel" => bytes::ApprovalAction::Cancel,
            _ => return Err("invalid approval action".into()),
        };
        checked_transcript(
            bytes::Approval {
                account: parse(&self.account)?,
                lifecycle_generation: parse(&self.lifecycle_generation)?,
                target: bytes::DeviceId::parse(parse(&self.target_roster)?, &self.target_device_id)
                    .map_err(|e| e.to_string())?,
                enrollment_id: parse(&self.enrollment_id)?,
                enrollment_version: parse(&self.enrollment_version)?,
                target_approval_fingerprint: parse(&self.target_approval_fingerprint)?,
                predecessor: self
                    .predecessor
                    .as_ref()
                    .map(|p| p.builder(&view.roster))
                    .transpose()?
                    .unwrap_or(bytes::Predecessor::Addition),
                approver: parse(&self.approver_device_id)?,
                approver_generation: parse(&self.approver_generation)?,
                actor_key_id: parse(&self.actor_key_id)?,
                challenge: challenge(&self.challenge_id, &self.nonce, &self.expires_at_ms)?,
            }
            .build(action)
            .map_err(|e| e.to_string())?,
            &self.transcript,
        )
    }
}

impl RemovalView {
    pub fn validate(&self) -> Result<String, String> {
        parse::<bytes::Ulid>(&self.removal_id)?;
        parse::<bytes::Ulid>(&self.account)?;
        parse::<bytes::PositiveDecimal>(&self.target_approval_generation)?;
        parse::<bytes::PositiveDecimal>(&self.state_version)?;
        parse::<bytes::Decimal>(&self.created_at_ms)?;
        parse::<bytes::Decimal>(&self.execute_after_ms)?;
        display_fields(
            &self.device_name,
            &self.platform,
            &self.signin_method,
            self.automatic_hold.as_deref(),
        )?;
        require(matches!(
            self.state.as_str(),
            "pending" | "cancelled" | "retiring" | "removed" | "rotated" | "superseded"
        ))?;
        let kind: bytes::RemovalKind = parse(&self.kind)?;
        require(kind != bytes::RemovalKind::RotateToken || self.target_roster == "rendezvous")?;
        // Removals carry no machine member, so a `pair` target is refused here: removing a
        // computer stays two removals, one per half.
        checked_code(
            &self.target_roster,
            &self.target_device_id,
            &self.ed25519_pubkey_hex,
            self.x25519_pubkey_hex.as_deref(),
            None,
            &self.target_approval_fingerprint,
        )
    }
}

impl RemovalChallenge {
    pub fn build(
        &self,
        view: &RemovalView,
        action: &str,
        actor: &str,
    ) -> Result<bytes::Transcript, String> {
        self.build_with_key(view, action, actor, "-")
    }

    /// The same checks for a phone, whose registered approval key signs. The challenge must
    /// also name the lifecycle, approval generation and key id of that registration.
    pub fn build_for_phone(
        &self,
        view: &RemovalView,
        action: &str,
        phone: &PhoneRegistration,
    ) -> Result<bytes::Transcript, String> {
        phone.validate()?;
        require(
            self.account == phone.account
                && self.lifecycle_generation == phone.lifecycle_generation
                && self.actor_approval_generation == phone.approval_generation,
        )?;
        self.build_with_key(view, action, &phone.device_id, &phone.phone_key_id)
    }

    fn build_with_key(
        &self,
        view: &RemovalView,
        action: &str,
        actor: &str,
        actor_key_id: &str,
    ) -> Result<bytes::Transcript, String> {
        view.validate()?;
        require(
            self.action == action
                && self.account == view.account
                && self.removal_id == view.removal_id
                && self.removal_version == view.state_version
                && self.target_roster == view.target_roster
                && self.target_device_id == view.target_device_id
                && self.target_approval_fingerprint == view.target_approval_fingerprint
                && self.target_approval_generation == view.target_approval_generation
                && self.kind == view.kind
                && self.ed25519_pubkey_hex == view.ed25519_pubkey_hex
                && self.x25519_pubkey_hex == view.x25519_pubkey_hex
                && self.actor_roster == "rendezvous"
                && self.actor_device_id == actor
                && self.actor_key_id == actor_key_id,
        )?;
        self.transcript_for(action)
    }

    /// The line to authorize a fresh removal of another device, before a card exists.
    pub fn build_other(
        &self,
        account: &str,
        target_x25519: &str,
        target_ed25519: &str,
        actor: &str,
        actor_key_id: &str,
    ) -> Result<bytes::Transcript, String> {
        require(
            self.account == account
                && self.target_roster == "rendezvous"
                && self.target_device_id == target_x25519
                && self.x25519_pubkey_hex.as_deref() == Some(target_x25519)
                && self.ed25519_pubkey_hex == target_ed25519
                && self.kind == "revoke"
                && self.action == "authorize"
                && self.removal_version == "1"
                && self.actor_roster == "rendezvous"
                && self.actor_device_id == actor
                && self.actor_device_id != self.target_device_id
                && self.actor_key_id == actor_key_id,
        )?;
        checked_code(
            "rendezvous",
            target_x25519,
            target_ed25519,
            Some(target_x25519),
            None,
            &self.target_approval_fingerprint,
        )?;
        self.transcript_for("authorize")
    }

    /// The line with which a device removes itself, signed by its device key. Every member of
    /// the challenge must name this device as both the target and the one who asks.
    pub fn build_self(
        &self,
        account: &str,
        device_id: &str,
        ed25519: &str,
    ) -> Result<bytes::Transcript, String> {
        self.build_self_with_key(account, device_id, ed25519, "-")
    }

    /// The same checks for a phone that has registered an approval key, which then signs in
    /// place of the device key. The challenge must also name the lifecycle, approval generation
    /// and key id of that registration.
    pub fn build_self_for_phone(
        &self,
        ed25519: &str,
        phone: &PhoneRegistration,
    ) -> Result<bytes::Transcript, String> {
        phone.validate()?;
        require(
            self.lifecycle_generation == phone.lifecycle_generation
                && self.actor_approval_generation == phone.approval_generation,
        )?;
        self.build_self_with_key(
            &phone.account,
            &phone.device_id,
            ed25519,
            &phone.phone_key_id,
        )
    }

    fn build_self_with_key(
        &self,
        account: &str,
        device_id: &str,
        ed25519: &str,
        actor_key_id: &str,
    ) -> Result<bytes::Transcript, String> {
        checked_code(
            &self.target_roster,
            &self.target_device_id,
            &self.ed25519_pubkey_hex,
            self.x25519_pubkey_hex.as_deref(),
            None,
            &self.target_approval_fingerprint,
        )?;
        require(
            self.account == account
                && self.target_roster == "rendezvous"
                && self.target_device_id == device_id
                && self.ed25519_pubkey_hex == ed25519
                && self.kind == "revoke"
                && self.action == "authorize"
                && self.removal_version == "1"
                && self.actor_roster == "rendezvous"
                && self.actor_device_id == device_id
                && self.actor_key_id == actor_key_id
                && self.actor_approval_generation == self.target_approval_generation,
        )?;
        self.transcript_for("authorize")
    }

    fn transcript_for(&self, action: &str) -> Result<bytes::Transcript, String> {
        let action = match action {
            "authorize" => bytes::RemovalAction::Authorize,
            "cancel" => bytes::RemovalAction::Cancel,
            _ => return Err("invalid removal action".into()),
        };
        checked_transcript(
            bytes::Removal {
                account: parse(&self.account)?,
                lifecycle_generation: parse(&self.lifecycle_generation)?,
                removal_id: parse(&self.removal_id)?,
                removal_version: parse(&self.removal_version)?,
                kind: parse(&self.kind)?,
                target: bytes::DeviceId::parse(parse(&self.target_roster)?, &self.target_device_id)
                    .map_err(|e| e.to_string())?,
                target_approval_generation: parse(&self.target_approval_generation)?,
                target_approval_fingerprint: parse(&self.target_approval_fingerprint)?,
                actor: parse(&self.actor_device_id)?,
                actor_approval_generation: parse(&self.actor_approval_generation)?,
                actor_key_id: parse(&self.actor_key_id)?,
                challenge: challenge(&self.challenge_id, &self.nonce, &self.expires_at_ms)?,
            }
            .build(action)
            .map_err(|e| e.to_string())?,
            &self.transcript,
        )
    }
}

impl MergeChallenge {
    /// Checks every member against the merge that the person saw and the phone's registered
    /// approval key, and builds the line to sign. The phone's account must be one of the two
    /// that are merged, in the lifecycle in which its key was registered.
    pub fn build_for_phone(
        &self,
        view: &MergeView,
        phone: &PhoneRegistration,
    ) -> Result<bytes::Transcript, String> {
        phone.validate()?;
        view.validate()?;
        require(
            self.merge_id == view.merge_id
                && self.merge_version == view.state_version
                && self.primary_account == view.primary_account
                && self.primary_lifecycle_generation == view.primary_lifecycle_generation
                && self.secondary_account == view.secondary_account
                && self.secondary_lifecycle_generation == view.secondary_lifecycle_generation
                && self.actor_account == phone.account
                && view.lifecycle_generation_of(&phone.account)
                    == Some(phone.lifecycle_generation.as_str())
                && self.actor_roster == "rendezvous"
                && self.actor_device_id == phone.device_id
                && self.actor_approval_generation == phone.approval_generation
                && self.actor_key_id == phone.phone_key_id,
        )?;
        checked_transcript(
            bytes::MergeCancel {
                merge_id: parse(&self.merge_id)?,
                merge_version: parse(&self.merge_version)?,
                primary_account: parse(&self.primary_account)?,
                primary_lifecycle_generation: parse(&self.primary_lifecycle_generation)?,
                secondary_account: parse(&self.secondary_account)?,
                secondary_lifecycle_generation: parse(&self.secondary_lifecycle_generation)?,
                actor_account: parse(&self.actor_account)?,
                actor: parse(&self.actor_device_id)?,
                actor_approval_generation: parse(&self.actor_approval_generation)?,
                phone_key_id: parse(&self.actor_key_id)?,
                challenge: challenge(&self.challenge_id, &self.nonce, &self.expires_at_ms)?,
            }
            .build(),
            &self.transcript,
        )
    }
}

/// The header with which a client asks for the certificate of the account's
/// signing key. Its value is `1`.
pub const ACCOUNT_KEY_HEADER: &str = "CK-Account-Key";

const ACCOUNT_KEY_CERTIFICATE: &str = "account_key_certificate";

/// The reply to a request with [`ACCOUNT_KEY_HEADER`]. An active one has one
/// member more than [`EnrollmentSuccess`] knows, and without the header that
/// member stays refused like any other unknown one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedEnrollment {
    pub reply: EnrollmentSuccess,
    /// The certificate as the service sent it, if it sent one. Nothing about
    /// it has been checked, not even its form.
    pub certificate: Option<serde_json::Value>,
}

impl<'de> Deserialize<'de> for CertifiedEnrollment {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut value = serde_json::Value::deserialize(d)?;
        let certificate = take_certificate(&mut value);
        let reply = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Self { reply, certificate })
    }
}

/// Only an active reply can have a certificate. In any other it stays where it
/// is, so that the reply is refused for it.
fn take_certificate(value: &mut serde_json::Value) -> Option<serde_json::Value> {
    let status = value.get("status");
    if status.is_some_and(|status| status != "active") {
        return None;
    }
    value.as_object_mut()?.remove(ACCOUNT_KEY_CERTIFICATE)
}

/// Read EnrollmentSuccess as well as older servers' active-only replies without
/// a status tag. Pending replies must never fall back to parse_enrollment_response,
/// whose success type always contains a device token.
pub fn parse_enrollment_success(raw: &[u8]) -> Result<EnrollmentSuccess, super::MessageError> {
    parse_success(raw, |_| None).map(|parsed| parsed.reply)
}

/// The same for a request with [`ACCOUNT_KEY_HEADER`].
pub fn parse_certified_enrollment(raw: &[u8]) -> Result<CertifiedEnrollment, super::MessageError> {
    parse_success(raw, take_certificate)
}

fn parse_success(
    raw: &[u8],
    take_certificate: fn(&mut serde_json::Value) -> Option<serde_json::Value>,
) -> Result<CertifiedEnrollment, super::MessageError> {
    let mut value =
        crate::strict_json::parse(raw).map_err(|e| super::MessageError::Serde(e.to_string()))?;
    if value.get("status").is_none() {
        let old = super::parse_enrollment_response(raw)?;
        return Ok(CertifiedEnrollment {
            reply: EnrollmentSuccess::Active(ActiveEnrollment {
                enrollment_id: String::new(),
                device_token: old.device_token,
                token_expires_at_ms: old.token_expires_at_ms,
                account_signing_key: old.account_signing_key,
                registry_snapshot: old.registry_snapshot,
            }),
            certificate: take_certificate(&mut value),
        });
    }
    let mut certificate = None;
    let reply: EnrollmentSuccess =
        if value.get("status").and_then(serde_json::Value::as_str) == Some("active") {
            // Signature verification sees decoded strings, not their wire spelling.
            let mut value = super::json::parse(raw)?;
            certificate = take_certificate(&mut value);
            serde_json::from_value(value)
        } else {
            // Pending replies allow a JSON integer for retry_after_s.
            serde_json::from_slice(raw)
        }
        .map_err(|e| super::MessageError::Serde(e.to_string()))?;
    match &reply {
        EnrollmentSuccess::Active(a) => {
            parse::<bytes::Ulid>(&a.enrollment_id).map_err(super::MessageError::Validation)?;
        }
        EnrollmentSuccess::Pending {
            enrollment,
            enrollment_token,
            ..
        } => {
            enrollment
                .validate()
                .map_err(super::MessageError::Validation)?;
            if enrollment_token.is_empty() {
                return Err(super::MessageError::Validation(
                    "empty enrollment token".into(),
                ));
            }
        }
    }
    Ok(CertifiedEnrollment { reply, certificate })
}

#[cfg(test)]
#[path = "approval_wire_pair_flow_tests.rs"]
mod pair_flow_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../test-vectors/device-approval/responses.json"
        ))
        .unwrap()
    }

    #[test]
    fn frozen_response_vectors_parse_without_a_device_token_for_pending() {
        let v = vectors();
        let pending =
            parse_enrollment_success(&serde_json::to_vec(&v["pending"]).unwrap()).unwrap();
        let EnrollmentSuccess::Pending {
            enrollment,
            retry_after_s,
            ..
        } = pending
        else {
            panic!("pending is not active")
        };
        assert_eq!(enrollment.validate().unwrap(), "8770-3785-4794");
        assert_eq!(retry_after_s, 60);
        assert!(matches!(
            parse_enrollment_success(&serde_json::to_vec(&v["active"]).unwrap()).unwrap(),
            EnrollmentSuccess::Active(_)
        ));
        let mut legacy = v["active"].clone();
        legacy.as_object_mut().unwrap().remove("status");
        legacy.as_object_mut().unwrap().remove("enrollment_id");
        assert!(matches!(
            parse_enrollment_success(&serde_json::to_vec(&legacy).unwrap()).unwrap(),
            EnrollmentSuccess::Active(_)
        ));
    }

    #[test]
    fn only_a_request_that_asked_accepts_a_certificate_and_only_in_an_active_reply() {
        let certificate = json!({"document": "{}", "key_id": "account-key-1", "signature": "00"});
        let mut active = vectors()["active"].clone();
        active[ACCOUNT_KEY_CERTIFICATE] = certificate.clone();
        let raw = serde_json::to_vec(&active).unwrap();
        assert!(parse_enrollment_success(&raw).is_err());
        assert!(serde_json::from_slice::<EnrollmentSuccess>(&raw).is_err());
        for parsed in [
            parse_certified_enrollment(&raw).unwrap(),
            serde_json::from_slice(&raw).unwrap(),
        ] {
            assert!(matches!(parsed.reply, EnrollmentSuccess::Active(_)));
            assert_eq!(parsed.certificate.as_ref(), Some(&certificate));
        }
        active["another"] = json!("member");
        let raw = serde_json::to_vec(&active).unwrap();
        assert!(parse_certified_enrollment(&raw).is_err());

        let mut pending = vectors()["pending"].clone();
        let raw = serde_json::to_vec(&pending).unwrap();
        assert_eq!(parse_certified_enrollment(&raw).unwrap().certificate, None);
        pending[ACCOUNT_KEY_CERTIFICATE] = certificate;
        let raw = serde_json::to_vec(&pending).unwrap();
        assert!(parse_certified_enrollment(&raw).is_err());
        assert!(serde_json::from_slice::<CertifiedEnrollment>(&raw).is_err());
    }

    #[test]
    fn tagged_active_rejects_nonminimal_escape_in_signed_snapshot() {
        use crate::rdv::{
            verify_payload_signature, AccountSigningKeyPair, JsonError, MessageError,
        };

        let v = vectors();
        let mut active = v["active"].clone();
        let key = AccountSigningKeyPair::from_seed("test-key", [7; 32]);
        let enrollment = &v["pending"]["enrollment"];
        let payload = json!({
            "type": "registry_snapshot",
            "server_seq": "1",
            "devices": [{
                "x25519_pubkey_hex": enrollment["x25519_pubkey_hex"],
                "ed25519_pubkey_hex": enrollment["ed25519_pubkey_hex"],
                "name": "office/desk",
                "platform": "macos",
                "candidates": [],
                "last_seen_ms": "1000",
                "online": true,
                "reenrolled_after_tombstone": false,
            }],
        });
        active["account_signing_key"] = json!(key.pin());
        active["registry_snapshot"] = json!({
            "type": "signed",
            "key_id": key.key_id(),
            "sig_hex": key.sign_value(&payload).unwrap(),
            "payload": payload,
        });
        let literal = serde_json::to_string(&active).unwrap();
        let EnrollmentSuccess::Active(parsed) =
            parse_enrollment_success(literal.as_bytes()).unwrap()
        else {
            panic!("the tagged active response must parse as active");
        };
        let snapshot = parsed.registry_snapshot;
        verify_payload_signature(
            &key.pin(),
            &snapshot.key_id,
            &snapshot.payload,
            &snapshot.sig_hex,
        )
        .unwrap();

        let escaped = literal.replace("office/desk", r"office\/desk");
        assert_ne!(escaped, literal);
        assert!(matches!(
            parse_enrollment_success(escaped.as_bytes()),
            Err(MessageError::Json(JsonError::NonMinimalEscape(_)))
        ));
    }

    #[test]
    fn closed_responses_refuse_unknown_code_bad_keys_numbers_nulls_and_duplicates() {
        for (path, value) in [
            ("code", json!("8770-3785-4794")),
            ("fingerprint", json!("11".repeat(32))),
            ("x25519_pubkey_hex", Value::Null),
            ("state_version", json!(1)),
            ("state_version", json!("01")),
            ("roster", json!("machine")),
            ("signin_method", json!("guessed")),
        ] {
            let mut pending = vectors()["pending"].clone();
            pending["enrollment"][path] = value;
            assert!(
                parse_enrollment_success(&serde_json::to_vec(&pending).unwrap()).is_err(),
                "{path}"
            );
        }
        let raw = serde_json::to_string(&vectors()["pending"])
            .unwrap()
            .replace(
                "\"state_version\":\"1\"",
                "\"state_version\":\"1\",\"state_version\":\"2\"",
            );
        assert!(parse_enrollment_success(raw.as_bytes()).is_err());
        let mut active = vectors()["active"].clone();
        active["status"] = Value::Null;
        assert!(parse_enrollment_success(&serde_json::to_vec(&active).unwrap()).is_err());
        let mut pending = vectors()["pending"].clone();
        pending["device_token"] = json!("must-not-install");
        assert!(parse_enrollment_success(&serde_json::to_vec(&pending).unwrap()).is_err());
    }

    #[test]
    fn machine_cards_use_machine_f_not_the_legacy_key_fingerprint() {
        let ed = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";
        let (fingerprint, code) =
            fingerprint_code("machine", "01ARZ3NDEKTSV4RRFFQ69G5FAW", ed, None).unwrap();
        assert_eq!(
            fingerprint,
            "d7970dfb76fb5257abfc1d7ca4f1ceabf40a0e9e10b97cdd3db5f4b729f14b20"
        );
        assert_eq!(code, "8133-2194-9783");
        assert!(fingerprint_code("machine", "01ARZ3NDEKTSV4RRFFQ69G5FAW", ed, Some(ed)).is_err());
    }

    const MACHINE_KEY_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAY";

    /// The frozen pending view as a computer pair: the same Connected Devices keys plus an
    /// account machine key, under the pair approval fingerprint that covers all three.
    fn pair_view() -> EnrollmentView {
        let mut view: EnrollmentView =
            serde_json::from_value(vectors()["pending"]["enrollment"].clone()).unwrap();
        view.roster = "pair".into();
        view.machine = Some(PairMachine {
            key_id: MACHINE_KEY_ID.into(),
            ed25519_pubkey_hex: ACTOR_ED.into(),
        });
        view.fingerprint = target_fingerprint_code(
            &view.roster,
            &view.device_id,
            &view.ed25519_pubkey_hex,
            view.x25519_pubkey_hex.as_deref(),
            view.machine.as_ref(),
        )
        .unwrap()
        .0;
        view
    }

    fn served_approval(challenge: &ActionChallenge) -> String {
        bytes::Approval {
            account: parse(&challenge.account).unwrap(),
            lifecycle_generation: parse(&challenge.lifecycle_generation).unwrap(),
            target: bytes::DeviceId::parse(
                parse(&challenge.target_roster).unwrap(),
                &challenge.target_device_id,
            )
            .unwrap(),
            enrollment_id: parse(&challenge.enrollment_id).unwrap(),
            enrollment_version: parse(&challenge.enrollment_version).unwrap(),
            target_approval_fingerprint: parse(&challenge.target_approval_fingerprint).unwrap(),
            predecessor: bytes::Predecessor::Addition,
            approver: parse(&challenge.approver_device_id).unwrap(),
            approver_generation: parse(&challenge.approver_generation).unwrap(),
            actor_key_id: parse(&challenge.actor_key_id).unwrap(),
            challenge: bytes::Challenge {
                id: parse(&challenge.challenge_id).unwrap(),
                nonce: parse(&challenge.nonce).unwrap(),
                expires_at_ms: parse(&challenge.expires_at_ms).unwrap(),
            },
        }
        .build(bytes::ApprovalAction::Approve)
        .unwrap()
        .as_str()
        .to_owned()
    }

    #[test]
    fn a_pair_card_shows_every_key_its_code_covers() {
        let view = pair_view();
        let code = view.validate().unwrap();
        let line = format!(
            "ck-device-fingerprint-v1|pair|{ACTOR_ED}|{}|{}",
            view.device_id, view.ed25519_pubkey_hex
        );
        let digest = <sha2::Sha256 as sha2::Digest>::digest(line.as_bytes());
        assert_eq!(view.fingerprint, hex::encode(digest));
        let number = u64::from_be_bytes(digest[..8].try_into().unwrap()) % 1_000_000_000_000;
        let digits = format!("{number:012}");
        assert_eq!(
            code,
            format!("{}-{}-{}", &digits[..4], &digits[4..8], &digits[8..])
        );
        assert!(view.is_computer_pair());

        // The single-roster line over the same Connected Devices keys is a different code,
        // so a server cannot show a pair and have it approved as a plain join.
        let mut rendezvous_fingerprint = view.clone();
        rendezvous_fingerprint.fingerprint = fingerprint_code(
            "rendezvous",
            &view.device_id,
            &view.ed25519_pubkey_hex,
            view.x25519_pubkey_hex.as_deref(),
        )
        .unwrap()
        .0;
        assert!(rendezvous_fingerprint.validate().is_err());

        let mut no_machine = view.clone();
        no_machine.machine = None;
        assert!(no_machine.validate().is_err());
        let mut plain_with_machine = view.clone();
        plain_with_machine.roster = "rendezvous".into();
        assert!(plain_with_machine.validate().is_err());
        let mut same_keys = view.clone();
        same_keys.machine.as_mut().unwrap().ed25519_pubkey_hex = view.ed25519_pubkey_hex.clone();
        assert!(same_keys.validate().is_err());
        let mut bad_key_id = view.clone();
        bad_key_id.machine.as_mut().unwrap().key_id = "key".into();
        assert!(bad_key_id.validate().is_err());
        let mut replacement = view.clone();
        replacement.predecessor = Some(predecessor());
        assert!(replacement.validate().is_err());

        // The machine member is a closed object, present or absent but never null.
        let mut extra = serde_json::to_value(&view).unwrap();
        extra["machine"]["device_name"] = json!("Office computer");
        assert!(serde_json::from_value::<EnrollmentView>(extra).is_err());
        let mut null = serde_json::to_value(&view).unwrap();
        null["machine"] = Value::Null;
        assert!(serde_json::from_value::<EnrollmentView>(null).is_err());
        let round_trip: EnrollmentView =
            serde_json::from_value(serde_json::to_value(&view).unwrap()).unwrap();
        assert_eq!(round_trip, view);
        assert!(serde_json::to_value(&no_machine)
            .unwrap()
            .get("machine")
            .is_none());
    }

    #[test]
    fn a_pair_approval_signs_only_the_machine_key_on_the_card() {
        let view = pair_view();
        let mut challenge = challenge_for(&view);
        challenge.transcript = served_approval(&challenge);
        let fields: Vec<&str> = challenge.transcript.split('|').collect();
        assert_eq!(fields[4], "pair");
        assert_eq!(fields[9..12], ["-", "-", "-"]);
        assert_eq!(
            challenge.build(&view, "approve", X_ACTOR).unwrap().as_str(),
            challenge.transcript
        );

        let mut other_machine = challenge.clone();
        other_machine.machine.as_mut().unwrap().ed25519_pubkey_hex =
            "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394".into();
        assert!(other_machine.build(&view, "approve", X_ACTOR).is_err());
        let mut no_machine = challenge.clone();
        no_machine.machine = None;
        assert!(no_machine.build(&view, "approve", X_ACTOR).is_err());

        // A pair never replaces a device and is never a removal target.
        assert_eq!(
            bytes::Predecessor::parse(bytes::Roster::Pair, X_ACTOR, "3", PREDECESSOR_FINGERPRINT),
            Err(bytes::Error::PairRoster)
        );
        let removal = bytes::Removal {
            account: parse(&view.account).unwrap(),
            lifecycle_generation: parse("0").unwrap(),
            removal_id: parse(MACHINE_KEY_ID).unwrap(),
            removal_version: parse("1").unwrap(),
            kind: bytes::RemovalKind::Revoke,
            target: bytes::DeviceId::parse(bytes::Roster::Pair, &view.device_id).unwrap(),
            target_approval_generation: parse("1").unwrap(),
            target_approval_fingerprint: parse(&view.fingerprint).unwrap(),
            actor: parse(X_ACTOR).unwrap(),
            actor_approval_generation: parse("4").unwrap(),
            actor_key_id: parse("-").unwrap(),
            challenge: bytes::Challenge {
                id: parse(&challenge.challenge_id).unwrap(),
                nonce: parse(NONCE).unwrap(),
                expires_at_ms: parse("1900000000123").unwrap(),
            },
        };
        assert_eq!(
            removal.build(bytes::RemovalAction::Authorize).unwrap_err(),
            bytes::Error::PairRoster
        );
    }

    // A replacement approval: the view and its challenge carry the same closed
    // predecessor object, so the rebuilt A transcript must equal the served one.
    const X_ACTOR: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const ACTOR_ED: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const PREDECESSOR_FINGERPRINT: &str =
        "1967a299914b432a3ae59d1b7184cf63ce149f20de4cdc9a7de619065a155d84";
    const NONCE: &str = "-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s";

    fn predecessor() -> PredecessorView {
        PredecessorView {
            device_id: X_ACTOR.into(),
            approval_generation: "3".into(),
            approval_fingerprint: PREDECESSOR_FINGERPRINT.into(),
        }
    }

    /// The frozen pending view as a replacement: other message keys, a matching
    /// target fingerprint, and the closed predecessor the challenge echoes.
    fn replacement_view() -> EnrollmentView {
        let mut view: EnrollmentView =
            serde_json::from_value(vectors()["pending"]["enrollment"].clone()).unwrap();
        view.ed25519_pubkey_hex = ACTOR_ED.into();
        view.fingerprint = fingerprint_code(
            &view.roster,
            &view.device_id,
            &view.ed25519_pubkey_hex,
            view.x25519_pubkey_hex.as_deref(),
        )
        .unwrap()
        .0;
        view.predecessor = Some(predecessor());
        view
    }

    fn challenge_for(view: &EnrollmentView) -> ActionChallenge {
        ActionChallenge {
            challenge_id: "01ARZ3NDEKTSV4RRFFQ69G5FAX".into(),
            nonce: NONCE.into(),
            expires_at_ms: "1900000000123".into(),
            account: view.account.clone(),
            lifecycle_generation: "0".into(),
            enrollment_id: view.enrollment_id.clone(),
            enrollment_version: view.state_version.clone(),
            action: "approve".into(),
            target_roster: view.roster.clone(),
            target_device_id: view.device_id.clone(),
            target_approval_fingerprint: view.fingerprint.clone(),
            ed25519_pubkey_hex: view.ed25519_pubkey_hex.clone(),
            x25519_pubkey_hex: view.x25519_pubkey_hex.clone(),
            approver_roster: "rendezvous".into(),
            approver_device_id: X_ACTOR.into(),
            approver_generation: "4".into(),
            actor_key_id: "-".into(),
            predecessor: view.predecessor.clone(),
            machine: view.machine.clone(),
            transcript: String::new(),
        }
    }

    #[test]
    fn replacement_view_and_challenge_agree_on_the_closed_predecessor() {
        let view = replacement_view();
        view.validate().unwrap();
        let mut challenge = challenge_for(&view);
        // A server serves the typed builder's own bytes. Seed the served transcript
        // from that builder; `build` then rebuilds the same bytes from the view,
        // challenge and actor and compares them.
        let predecessor = challenge
            .predecessor
            .as_ref()
            .unwrap()
            .builder(&view.roster)
            .unwrap();
        let target = bytes::DeviceId::parse(
            parse(&challenge.target_roster).unwrap(),
            &challenge.target_device_id,
        )
        .unwrap();
        challenge.transcript = bytes::Approval {
            account: parse(&challenge.account).unwrap(),
            lifecycle_generation: parse(&challenge.lifecycle_generation).unwrap(),
            target,
            enrollment_id: parse(&challenge.enrollment_id).unwrap(),
            enrollment_version: parse(&challenge.enrollment_version).unwrap(),
            target_approval_fingerprint: parse(&challenge.target_approval_fingerprint).unwrap(),
            predecessor,
            approver: parse(&challenge.approver_device_id).unwrap(),
            approver_generation: parse(&challenge.approver_generation).unwrap(),
            actor_key_id: parse(&challenge.actor_key_id).unwrap(),
            challenge: bytes::Challenge {
                id: parse(&challenge.challenge_id).unwrap(),
                nonce: parse(&challenge.nonce).unwrap(),
                expires_at_ms: parse(&challenge.expires_at_ms).unwrap(),
            },
        }
        .build(bytes::ApprovalAction::Approve)
        .map_err(|e| e.to_string())
        .unwrap()
        .as_str()
        .to_owned();
        let fields: Vec<&str> = challenge.transcript.split('|').collect();
        assert_eq!(
            fields[9..12],
            [X_ACTOR, "3", PREDECESSOR_FINGERPRINT],
            "transcript A predecessor fields come only from the challenge"
        );
        let rebuilt = challenge.build(&view, "approve", X_ACTOR).unwrap();
        assert_eq!(rebuilt.as_str(), challenge.transcript);

        let mut addition = challenge_for(&view);
        addition.predecessor = None;
        let target = bytes::DeviceId::parse(
            parse(&addition.target_roster).unwrap(),
            &addition.target_device_id,
        )
        .unwrap();
        addition.transcript = bytes::Approval {
            account: parse(&addition.account).unwrap(),
            lifecycle_generation: parse(&addition.lifecycle_generation).unwrap(),
            target,
            enrollment_id: parse(&addition.enrollment_id).unwrap(),
            enrollment_version: parse(&addition.enrollment_version).unwrap(),
            target_approval_fingerprint: parse(&addition.target_approval_fingerprint).unwrap(),
            predecessor: bytes::Predecessor::Addition,
            approver: parse(&addition.approver_device_id).unwrap(),
            approver_generation: parse(&addition.approver_generation).unwrap(),
            actor_key_id: parse(&addition.actor_key_id).unwrap(),
            challenge: bytes::Challenge {
                id: parse(&addition.challenge_id).unwrap(),
                nonce: parse(&addition.nonce).unwrap(),
                expires_at_ms: parse(&addition.expires_at_ms).unwrap(),
            },
        }
        .build(bytes::ApprovalAction::Approve)
        .map_err(|e| e.to_string())
        .unwrap()
        .as_str()
        .to_owned();
        assert_eq!(
            addition.transcript.split('|').collect::<Vec<_>>()[9..12],
            ["-", "-", "-"]
        );
    }

    #[test]
    fn predecessor_refuses_an_extra_member_a_cross_roster_id_and_a_disagreeing_challenge() {
        let view = replacement_view();
        // The object is closed: a nested key or a name member is not a
        // predecessor, and neither is a missing field.
        let mut extra = serde_json::to_value(&view).unwrap();
        extra["predecessor"]["ed25519_pubkey_hex"] = json!(ACTOR_ED);
        assert!(serde_json::from_value::<EnrollmentView>(extra).is_err());
        let mut extra = serde_json::to_value(&view).unwrap();
        extra["predecessor"]["device_name"] = json!("Office computer");
        assert!(serde_json::from_value::<EnrollmentView>(extra).is_err());
        let mut missing = serde_json::to_value(&view).unwrap();
        missing["predecessor"]
            .as_object_mut()
            .unwrap()
            .remove("approval_fingerprint");
        assert!(serde_json::from_value::<EnrollmentView>(missing).is_err());

        // A ULID follows the machine-roster id grammar, so it cannot name the
        // predecessor of a rendezvous target. The object parses; validating it
        // against the enclosing roster is what refuses it, and the challenge
        // carries the same object to the same refusal.
        let mut nested = serde_json::to_value(&view).unwrap();
        nested["predecessor"]["device_id"] = json!("01ARZ3NDEKTSV4RRFFQ69G5FAW");
        let cross: EnrollmentView = serde_json::from_value(nested).unwrap();
        assert!(cross.validate().is_err());
        assert!(challenge_for(&cross)
            .build(&cross, "approve", X_ACTOR)
            .is_err());

        // The other direction: a machine view's predecessor has to be a ULID, so
        // the rendezvous X25519 id the rendezvous case uses is refused.
        let mut machine = view.clone();
        machine.roster = "machine".into();
        machine.device_id = "01ARZ3NDEKTSV4RRFFQ69G5FAX".into();
        machine.x25519_pubkey_hex = None;
        machine.fingerprint = fingerprint_code("machine", &machine.device_id, ACTOR_ED, None)
            .unwrap()
            .0;
        machine.predecessor = Some(PredecessorView {
            device_id: "01ARZ3NDEKTSV4RRFFQ69G5FAW".into(),
            approval_generation: "1".into(),
            approval_fingerprint: PREDECESSOR_FINGERPRINT.into(),
        });
        assert!(machine.validate().is_ok(), "{:?}", machine.validate());
        machine.predecessor = Some(predecessor());
        assert!(machine.validate().is_err());

        // A challenge that retires a different predecessor than the card shows
        // must refuse before any signature is produced.
        let mut other = predecessor();
        other.approval_generation = "4".into();
        let mut differs = challenge_for(&view);
        differs.predecessor = Some(other);
        assert_eq!(
            differs.build(&view, "approve", X_ACTOR).unwrap_err(),
            "challenge or view context does not match the requested card"
        );
    }

    /// The recorded challenge of a phone that removes itself with its approval key, and that
    /// phone's registration.
    fn own_removal() -> (Value, PhoneRegistration) {
        let set: Value = serde_json::from_str(include_str!(
            "../../../../test-vectors/device-approval-phone/routes.json"
        ))
        .unwrap();
        let route = set["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|route| route["route"] == "selfRevoke")
            .unwrap();
        let challenge: Value =
            serde_json::from_str(route["challenge_body"].as_str().unwrap()).unwrap();
        let text = |name: &str| challenge[name].as_str().unwrap().to_owned();
        let phone = PhoneRegistration {
            account: text("account"),
            lifecycle_generation: text("lifecycle_generation"),
            device_id: text("target_device_id"),
            approval_generation: text("target_approval_generation"),
            phone_key_id: text("actor_key_id"),
            p256_pubkey_hex: route["proofs"][0]["public_key_hex"]
                .as_str()
                .unwrap()
                .into(),
        };
        (challenge, phone)
    }

    #[test]
    fn a_phone_builds_its_own_removal_only_for_its_registered_key() {
        let (recorded, phone) = own_removal();
        let ed25519 = recorded["ed25519_pubkey_hex"].as_str().unwrap();
        let read = |value: &Value| serde_json::from_value::<RemovalChallenge>(value.clone());
        let good = read(&recorded).unwrap();
        let line = good.build_self_for_phone(ed25519, &phone).unwrap();
        assert_eq!(line.as_str(), good.transcript);
        assert!(line
            .as_str()
            .starts_with("ck-phone-device-removal-authorize-v1|"));

        // The device key's form and the approval key's form never accept each other's challenge.
        assert!(good
            .build_self(&phone.account, &phone.device_id, ed25519)
            .is_err());
        let mut for_device_key = good.clone();
        for_device_key.actor_key_id = "-".into();
        let mut fields: Vec<&str> = good.transcript.split('|').collect();
        fields[0] = "ck-device-removal-authorize-v1";
        fields[14] = "-";
        for_device_key.transcript = fields.join("|");
        for_device_key
            .build_self(&phone.account, &phone.device_id, ed25519)
            .unwrap();
        assert!(for_device_key
            .build_self_for_phone(ed25519, &phone)
            .is_err());

        assert!(good.build_self_for_phone(ACTOR_ED, &phone).is_err());
        for (member, value) in [
            ("account", "01ARZ3NDEKTSV4RRFFQ69G5FAZ"),
            ("lifecycle_generation", "1"),
            ("device_id", X_ACTOR),
            ("approval_generation", "4"),
            ("phone_key_id", "01ARZ3NDEKTSV4RRFFQ69G5FAZ"),
            ("p256_pubkey_hex", "04"),
        ] {
            let mut other = serde_json::to_value(&phone).unwrap();
            other[member] = json!(value);
            let other: PhoneRegistration = serde_json::from_value(other).unwrap();
            assert!(
                good.build_self_for_phone(ed25519, &other).is_err(),
                "{member}"
            );
        }
        for member in recorded.as_object().unwrap().keys() {
            let mut bad = recorded.clone();
            bad[member] = json!(format!("{}1", recorded[member].as_str().unwrap()));
            assert!(
                read(&bad)
                    .unwrap()
                    .build_self_for_phone(ed25519, &phone)
                    .is_err(),
                "{member}"
            );
        }
    }
}
