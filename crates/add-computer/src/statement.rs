use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    exchange::Approved,
    payload::{effective_after, lowercase_hex, pairing_id, ulid, valid_name},
    wire::{check, decode, encode, present, MAX_SAFE},
    ApproverClass, Error, StoredApproval,
};

const VERSION: &str = "ck-add-computer-statement/v1";
const WEEK: u64 = 604_800_000;
const FUTURE_SKEW: u64 = 300_000;

/// A paired computer and the ID under which it knows the phone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    /// Recipient's Connected Devices public key, 64 lowercase hex characters.
    pub device_key: String,
    /// Exact pairing ID, 1–96 ASCII letters, digits, colons, dots, underscores or hyphens.
    pub pairing_id: String,
}

impl Recipient {
    fn valid(&self) -> bool {
        lowercase_hex(&self.device_key, 64) && pairing_id(&self.pairing_id)
    }
}

/// The new computer named by a signed statement. The name is display text,
/// not additional proof of identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementComputer {
    /// Connected Devices X25519 public key, 64 lowercase hex characters.
    pub device_key: String,
    /// Connected Devices Ed25519 public key, 64 lowercase hex characters.
    pub ed25519: String,
    /// Computer ID, 32 lowercase hex characters.
    pub machine_id: String,
    /// Vault account machine public key, 64 lowercase hex characters.
    pub machine_key: String,
    /// The new computer's name exactly as shown to the approver.
    pub name: String,
}

/// The contents of a canonical statement. Obtain these from [`Statement::claims`]
/// after verification, then check them against the local pairing and account state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementClaims {
    // Declaring the ASCII member names in lexical order makes their JSON canonical.
    /// Account ID, a canonical ULID.
    pub account: String,
    /// Approval ID, 32 lowercase hex characters.
    pub approval_id: String,
    /// The phone's Connected Devices public key, 64 lowercase hex characters.
    pub approver: String,
    /// The new computer.
    pub computer: StatementComputer,
    /// Delay in milliseconds before the new computer may join.
    pub effective_after_ms: u64,
    /// Canonical ULID of the device's enrollment in the signed account list.
    pub enrollment_id: String,
    /// Exclusive expiry for first acceptance, in Unix milliseconds.
    pub expires_at_ms: u64,
    /// Recipients sharing this signing key, in ascending device-key order.
    #[serde(rename = "for")]
    pub recipients: Vec<Recipient>,
    /// Issue time in Unix milliseconds.
    pub issued_at_ms: u64,
    /// Earlier device key for this computer, if being replaced.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub replaces: Option<String>,
    /// The request ID that was bound to this exchange, a canonical ULID.
    pub request: String,
    /// The exchange's run identifier, 64 lowercase hex characters.
    pub run: String,
    /// The statement's wire version, separate from the exchange version.
    #[serde(rename = "v")]
    pub version: String,
}

impl StatementClaims {
    fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION {
            return Err(Error::Version);
        }
        check(
            ulid(&self.account)
                && ulid(&self.request)
                && ulid(&self.enrollment_id)
                && lowercase_hex(&self.approval_id, 32)
                && lowercase_hex(&self.approver, 64)
                && lowercase_hex(&self.computer.device_key, 64)
                && lowercase_hex(&self.computer.ed25519, 64)
                && lowercase_hex(&self.computer.machine_id, 32)
                && lowercase_hex(&self.computer.machine_key, 64)
                && valid_name(&self.computer.name)
                && effective_after(self.effective_after_ms)
                && self.expires_at_ms <= MAX_SAFE
                && self
                    .expires_at_ms
                    .checked_sub(self.issued_at_ms)
                    .is_some_and(|age| (1..=WEEK).contains(&age))
                && (1..=50).contains(&self.recipients.len())
                && self.recipients.iter().all(|r| {
                    r.valid()
                        && r.device_key != self.approver
                        && r.device_key != self.computer.device_key
                })
                && self
                    .recipients
                    .windows(2)
                    .all(|pair| pair[0].device_key < pair[1].device_key)
                && self
                    .replaces
                    .as_deref()
                    .is_none_or(|key| lowercase_hex(key, 64) && key != self.computer.device_key)
                && self.approver != self.computer.device_key
                && lowercase_hex(&self.run, 64),
        )
    }
}

fn signature_bytes(encoded: &str) -> Result<Vec<u8>, Error> {
    // P-256 has two at-most-33-byte DER integers. Validate their minimal
    // positive encoding and the low-S range even in builds without a verifier.
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    const HALF_ORDER: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31,
        0x92, 0xa8,
    ];
    fn integer(input: &[u8]) -> Option<([u8; 32], &[u8])> {
        let [2, len, data @ ..] = input else {
            return None;
        };
        let (bytes, rest) = data.split_at_checked(*len as usize)?;
        let (&first, _) = bytes.split_first()?;
        if first >= 128 {
            return None;
        }
        let unsigned = if first == 0 {
            if *bytes.get(1)? < 128 {
                return None;
            }
            &bytes[1..]
        } else {
            bytes
        };
        let mut scalar = [0; 32];
        scalar[32_usize.checked_sub(unsigned.len())?..].copy_from_slice(unsigned);
        Some((scalar, rest))
    }
    if encoded.len() > 96 {
        return Err(Error::Signature);
    }
    let bytes = decode(encoded).map_err(|_| Error::Signature)?;
    let [0x30, len, body @ ..] = bytes.as_slice() else {
        return Err(Error::Signature);
    };
    if *len as usize != body.len() {
        return Err(Error::Signature);
    }
    let (r, tail) = integer(body).ok_or(Error::Signature)?;
    let (s, end) = integer(tail).ok_or(Error::Signature)?;
    if !end.is_empty() || r >= ORDER || s > HALF_ORDER {
        return Err(Error::Signature);
    }
    Ok(bytes)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedText<T> {
    statement: T,
    signature: T,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    approval_sha256: Option<String>,
}

/// A statement and its hardware-generated signature, ready for the service.
#[derive(Clone, Copy, Debug)]
pub struct StatementEntry<'a> {
    /// The acknowledged phone statement.
    pub statement: &'a Statement,
    /// Unpadded base64url of a low-S P-256 DER signature.
    pub signature: &'a str,
    /// SHA-256 of the account approval transcript for a combined signature;
    /// omit for a signature over the statement text alone.
    pub approval_sha256: Option<&'a [u8; 32]>,
}

/// Write the one to four statements and their hardware-generated signatures
/// as the array sent to the service. For entries carrying `approval_sha256`,
/// sign [`Statement::combined_text`]; otherwise sign [`Statement::text`].
/// The writer checks signature form, not whether the signature verifies.
pub fn write_statements(entries: &[StatementEntry<'_>]) -> Result<Vec<u8>, Error> {
    check((1..=4).contains(&entries.len()))?;
    let entries = entries
        .iter()
        .map(|entry| {
            signature_bytes(entry.signature)?;
            let text =
                std::str::from_utf8(entry.statement.text()).expect("canonical statement is UTF-8");
            Ok(SignedText {
                statement: text,
                signature: entry.signature,
                approval_sha256: entry.approval_sha256.map(hex::encode),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(encode(&entries))
}

/// Find the single statement in a received array that names this exact
/// recipient and pairing ID and verifies with its registered approval key.
/// A statement for another key is not parsed. Check first-acceptance time and
/// local account bindings separately before using the result.
#[cfg(feature = "verify")]
pub fn verify_recipient(
    bundle: &[u8],
    recipient: &Recipient,
    sec1_public_key: &[u8],
) -> Result<Statement, Error> {
    check(recipient.valid())?;
    let entries: Vec<SignedText<String>> = crate::wire::parse_array(bundle)?;
    check((1..=4).contains(&entries.len()))?;
    let mut matched = None;
    for entry in entries {
        let approval_sha256 = entry
            .approval_sha256
            .as_deref()
            .map(|hex| {
                if !lowercase_hex(hex, 64) {
                    return Err(Error::Malformed);
                }
                let mut digest = [0; 32];
                hex::decode_to_slice(hex, &mut digest).map_err(|_| Error::Malformed)?;
                Ok(digest)
            })
            .transpose()?;
        let statement = match Statement::verify(
            entry.statement.as_bytes(),
            &entry.signature,
            sec1_public_key,
            approval_sha256.as_ref(),
        ) {
            Ok(statement) => statement,
            Err(Error::Signature) => continue,
            Err(other) => return Err(other),
        };
        if statement.claims().recipients.contains(recipient) {
            check(matched.is_none())?;
            matched = Some(statement);
        }
    }
    matched.ok_or(Error::NotAllowed)
}

fn statement_sha256(text: &[u8]) -> [u8; 32] {
    Sha256::digest(text).into()
}

fn combined_text(approval_sha256: &[u8; 32], statement_sha256: &[u8; 32]) -> String {
    format!(
        "ck-phone-device-add-both-v1|{}|{}",
        hex::encode(approval_sha256),
        hex::encode(statement_sha256)
    )
}

/// A statement prepared for signing before `m3`, not for delivery.
/// Keep its signature on the phone until [`Self::into_statement`] succeeds
/// with the positive receipt for the same approval. Discard the signature
/// if no matching positive receipt arrives.
#[derive(Debug)]
pub struct PreparedStatement {
    approved: Approved,
    statement: Statement,
}

impl PreparedStatement {
    pub(crate) fn new(
        approved: Approved,
        recipients: Vec<Recipient>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, Error> {
        let statement =
            Statement::from_approval(&approved, recipients, issued_at_ms, expires_at_ms)?;
        Ok(Self {
            approved,
            statement,
        })
    }

    /// Exact canonical UTF-8 bytes for a signature over the statement alone.
    pub fn text(&self) -> &[u8] {
        self.statement.text()
    }

    /// SHA-256 of the exact statement text, sent to the account service for
    /// a combined signature.
    pub fn statement_sha256(&self) -> [u8; 32] {
        self.statement.statement_sha256()
    }

    /// Exact ASCII line to sign with a key shared by the account and computers.
    /// Pass the SHA-256 of the account approval transcript.
    pub fn combined_text(&self, approval_sha256: &[u8; 32]) -> String {
        self.statement.combined_text(approval_sha256)
    }

    /// Allow delivery after a positive receipt for these exact inputs. A receipt
    /// for a different request, run, approval or computer returns `NotAllowed`.
    pub fn into_statement(self, stored: &StoredApproval) -> Result<Statement, Error> {
        check(&self.approved == stored.approved())?;
        Ok(self.statement)
    }
}

/// A closed, canonical statement for a subset of the computers approved in one
/// exchange. Sign [`Self::text`] or [`Self::combined_text`] with the phone's hardware key.
#[derive(Debug)]
pub struct Statement {
    claims: StatementClaims,
    text: Vec<u8>,
}

impl Statement {
    /// Build a statement from a phone's acknowledged exchange. Supply one
    /// non-empty recipient set per signing key and Unix millisecond times, with
    /// expiry at most seven days after issue. Only approved computers may be named.
    pub fn new(
        stored: &StoredApproval,
        recipients: Vec<Recipient>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, Error> {
        Self::from_approval(stored.approved(), recipients, issued_at_ms, expires_at_ms)
    }

    fn from_approval(
        approved: &Approved,
        mut recipients: Vec<Recipient>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, Error> {
        let approval = &approved.approval;
        let about = &approved.about;
        check(
            approval.approver.class == ApproverClass::Phone && (1..=50).contains(&recipients.len()),
        )?;
        check(recipients.iter().all(|r| {
            approval
                .computers
                .iter()
                .any(|computer| computer.device_key == r.device_key)
        }))?;
        recipients.sort_unstable_by(|a, b| a.device_key.cmp(&b.device_key));
        let claims = StatementClaims {
            account: approval.account.id.clone(),
            approval_id: approval.approval_id.clone(),
            approver: approval.approver.device_key.clone(),
            computer: StatementComputer {
                device_key: about.device_key.clone(),
                ed25519: about.ed25519.clone(),
                machine_id: about.machine_id.clone(),
                machine_key: about.machine_key.clone(),
                name: about.name.clone(),
            },
            effective_after_ms: approval.effective_after_ms,
            enrollment_id: about
                .member
                .as_ref()
                .map_or_else(|| approved.request.clone(), |m| m.enrollment_id.clone()),
            expires_at_ms,
            recipients,
            issued_at_ms,
            replaces: approval.replaces.clone(),
            request: approved.request.clone(),
            run: hex::encode(approved.run),
            version: VERSION.into(),
        };
        claims.validate()?;
        Ok(Self {
            text: encode(&claims),
            claims,
        })
    }

    /// Exact canonical UTF-8 bytes for a signature over the statement alone.
    pub fn text(&self) -> &[u8] {
        &self.text
    }

    /// SHA-256 of the exact statement text, sent to the account service for
    /// a combined signature.
    pub fn statement_sha256(&self) -> [u8; 32] {
        statement_sha256(self.text())
    }

    /// Exact ASCII line to sign with a key shared by the account and computers.
    /// Pass the SHA-256 of the account approval transcript.
    pub fn combined_text(&self, approval_sha256: &[u8; 32]) -> String {
        combined_text(approval_sha256, &self.statement_sha256())
    }

    /// The signed claims, including the recipient and membership bindings.
    pub fn claims(&self) -> &StatementClaims {
        &self.claims
    }

    /// Check the clock rules for first acceptance only, after signature and
    /// local binding checks. Do not apply this to a statement already accepted.
    pub fn check_first_acceptance(&self, now_ms: u64) -> Result<(), Error> {
        check(
            now_ms < self.claims.expires_at_ms
                && self.claims.issued_at_ms.saturating_sub(now_ms) <= FUTURE_SKEW,
        )
    }

    /// Check the low-S DER signature with the registered SEC1 P-256 public key
    /// over these exact bytes or, if `approval_sha256` is supplied, over the
    /// combined line only. Then parse and validate the statement's canonical form.
    /// This does not check the clock, the recipient or local account bindings.
    #[cfg(feature = "verify")]
    pub fn verify(
        text: &[u8],
        signature_b64url: &str,
        sec1_public_key: &[u8],
        approval_sha256: Option<&[u8; 32]>,
    ) -> Result<Self, Error> {
        use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
        let der = signature_bytes(signature_b64url)?;
        let signature = Signature::from_der(&der).map_err(|_| Error::Signature)?;
        let key = VerifyingKey::from_sec1_bytes(sec1_public_key).map_err(|_| Error::Signature)?;
        let combined;
        let signed = if let Some(approval_sha256) = approval_sha256 {
            combined = combined_text(approval_sha256, &statement_sha256(text));
            combined.as_bytes()
        } else {
            text
        };
        key.verify(signed, &signature)
            .map_err(|_| Error::Signature)?;
        let claims: StatementClaims = crate::wire::parse(text, usize::MAX)?;
        claims.validate()?;
        check(encode(&claims) == text)?;
        Ok(Self {
            claims,
            text: text.to_vec(),
        })
    }
}
