use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{rdv, strict_json};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{decode, Failure, RemovalSet, Ulid, ACCOUNT_ORIGIN};

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub struct StartReply {
    pub flow_id: String,
    pub approval_url: String,
    pub comparison_phrase: String,
    pub expires_at_ms: u64,
    pub set: RemovalSet,
}

impl StartReply {
    pub(super) fn read(body: Value, set: RemovalSet, origin: &Url) -> Result<Self, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Flow {
            flow_id: String,
            approval_url: String,
            comparison_phrase: String,
            expires_at_ms: u64,
        }
        let flow: Flow = decode(body)?;
        if !valid_approval_url(&flow.approval_url, &flow.flow_id, origin)
            || flow.comparison_phrase.is_empty()
            || flow.comparison_phrase.chars().any(char::is_control)
            || flow.expires_at_ms > MAX_SAFE_INTEGER
        {
            return Err(Failure::InvalidReply);
        }
        Ok(Self {
            flow_id: flow.flow_id,
            approval_url: flow.approval_url,
            comparison_phrase: flow.comparison_phrase,
            expires_at_ms: flow.expires_at_ms,
            set,
        })
    }
}

pub(super) fn valid_approval_url(url: &str, flow_id: &str, origin: &Url) -> bool {
    let Ok(url) = Url::parse(url) else {
        return false;
    };
    if url.origin() != origin.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/v1/machine/enroll"
        || url.fragment().is_some()
        || flow_id.parse::<Ulid>().is_err()
    {
        return false;
    }
    let (mut flow, mut token) = (false, false);
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "flow_id" if !flow && value == flow_id => flow = true,
            "open_token" if !token && decode_32(&value).is_some() => token = true,
            _ => return false,
        }
    }
    flow && token
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionChallenge {
    challenge: String,
    expires_at_ms: u64,
}

pub struct CheckedCompletion {
    sealed: String,
    transcript: String,
    pub expires_at_ms: u64,
}

impl CheckedCompletion {
    pub fn signing_bytes(&self) -> &[u8] {
        self.transcript.as_bytes()
    }

    pub(super) fn sealed(&self) -> &str {
        &self.sealed
    }
}

impl CompletionChallenge {
    /// Bind the readable challenge before signing the whole sealed string. The service
    /// checks its message authentication code. Both deadlines cap completion even when the two differ.
    pub fn check(
        self,
        account: &str,
        flow_id: &str,
        ed25519_pubkey: &[u8; 32],
        completion_code: &str,
    ) -> Result<CheckedCompletion, ProofError> {
        // The ASCII member names are in JSON Canonicalization Scheme order, and all numbers are
        // safe integers. Serializing these typed fields therefore reproduces the canonical bytes.
        #[derive(Deserialize, Serialize)]
        #[serde(deny_unknown_fields)]
        struct Sealed {
            account: String,
            completion_code_hash: String,
            expires_at_ms: u64,
            flow_id: String,
            issued_at_ms: u64,
            key_fingerprint: String,
            kid: String,
            nonce: String,
            purpose: String,
            signed_in_as: SignedInAs,
            v: u8,
        }
        #[derive(Deserialize, Serialize)]
        #[serde(deny_unknown_fields)]
        struct SignedInAs {
            #[serde(deserialize_with = "Option::deserialize")]
            email: Option<String>,
            #[serde(deserialize_with = "Option::deserialize")]
            github_login: Option<String>,
            method: String,
        }

        let invalid = ProofError::Invalid;
        let (payload, mac) = self.challenge.split_once('.').ok_or(invalid)?;
        decode_32(mac).ok_or(invalid)?;
        let payload = URL_SAFE_NO_PAD.decode(payload).map_err(|_| invalid)?;
        let value = strict_json::parse(&payload).map_err(|_| invalid)?;
        let claims: Sealed = serde_json::from_value(value).map_err(|_| invalid)?;
        let code = decode_32(completion_code).ok_or(invalid)?;
        let fingerprint = hex::encode(Sha256::digest(ed25519_pubkey));
        let code_hash = hex::encode(Sha256::digest(code));
        let identity_shape = match claims.signed_in_as.method.as_str() {
            "github" => {
                claims.signed_in_as.github_login.is_some() && claims.signed_in_as.email.is_none()
            }
            "email" => {
                claims.signed_in_as.github_login.is_none() && claims.signed_in_as.email.is_some()
            }
            "passkey" => {
                claims.signed_in_as.github_login.is_none() && claims.signed_in_as.email.is_none()
            }
            "apple" | "google" => claims.signed_in_as.github_login.is_none(),
            _ => false,
        };
        if claims.v != 1
            || !(1..=32).contains(&claims.kid.len())
            || !claims
                .kid
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            || claims.purpose != "machine_complete"
            || claims.account != account
            || account.parse::<Ulid>().is_err()
            || claims.flow_id != flow_id
            || flow_id.parse::<Ulid>().is_err()
            || claims.key_fingerprint != fingerprint
            || claims.completion_code_hash != code_hash
            || decode_32(&claims.nonce).is_none()
            || claims.issued_at_ms > claims.expires_at_ms
            || claims.expires_at_ms - claims.issued_at_ms > 300_000
            || claims.expires_at_ms > MAX_SAFE_INTEGER
            || self.expires_at_ms > MAX_SAFE_INTEGER
            || !identity_shape
            || serde_json::to_vec(&claims).map_err(|_| invalid)? != payload
        {
            return Err(invalid);
        }
        let transcript = format!(
            "cortexkit-machine-complete|v1|account.cortexkit.io|{account}|{flow_id}|{fingerprint}|{code_hash}|{}",
            self.challenge,
        );
        Ok(CheckedCompletion {
            sealed: self.challenge,
            transcript,
            expires_at_ms: self.expires_at_ms.min(claims.expires_at_ms),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionProof {
    pub attestation: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    Invalid,
    Expired,
}

/// Check the readable bindings of a new or recovered proof and return its expiry in Unix
/// milliseconds. Signature verification and one-use enforcement belong to the service.
pub fn validate_proof(
    attestation: &str,
    account: &str,
    target_x25519: &str,
    service_now_ms: u64,
) -> Result<u64, ProofError> {
    #[derive(Deserialize)]
    struct Header {
        typ: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Claims {
        iss: String,
        aud: String,
        account: String,
        purpose: String,
        operation: String,
        target: Target,
        request_hash: String,
        auth_time: u64,
        iat: u64,
        exp: u64,
        jti: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Target {
        account: String,
        device_id: String,
    }

    let invalid = ProofError::Invalid;
    let mut parts = attestation.split('.');
    let header: Header = decode_part(parts.next().ok_or(invalid)?)?;
    let claims: Claims = decode_part(parts.next().ok_or(invalid)?)?;
    let signature = parts.next().ok_or(invalid)?;
    if parts.next().is_some()
        || URL_SAFE_NO_PAD.decode(signature).map_err(|_| invalid)?.len() != 64
        || header.typ != "ck-step-up+jwt"
        || claims.iss != ACCOUNT_ORIGIN
        || claims.aud != "cortexkit-account:step-up:device_remove"
        || claims.account != account
        || account.parse::<Ulid>().is_err()
        || claims.purpose != "step_up"
        || claims.operation != "device_remove"
        || claims.target.account != account
        || claims.target.device_id != target_x25519
        || target_x25519.parse::<rdv::device_approval::X25519PublicKey>().is_err()
        // The operation has no mutation body: the canonical request is the empty JSON object.
        || claims.request_hash != "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        || claims.iat != claims.auth_time
        || claims.iat.checked_add(300) != Some(claims.exp)
        || claims.exp > MAX_SAFE_INTEGER
        || claims.jti.parse::<Ulid>().is_err()
    {
        return Err(invalid);
    }
    let expires_at_ms = claims.exp * 1_000;
    if expires_at_ms <= service_now_ms {
        return Err(ProofError::Expired);
    }
    Ok(expires_at_ms)
}

fn decode_part<T: serde::de::DeserializeOwned>(part: &str) -> Result<T, ProofError> {
    let raw = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| ProofError::Invalid)?;
    let value = strict_json::parse(&raw).map_err(|_| ProofError::Invalid)?;
    serde_json::from_value(value).map_err(|_| ProofError::Invalid)
}

fn decode_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 43 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(value).ok()?.try_into().ok()
}
