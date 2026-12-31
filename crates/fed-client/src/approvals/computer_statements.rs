use super::{
    http::{read_bounded_json, single_attempt_client},
    ApprovalError, Refusal,
};
use crate::capabilities::device_route_url;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{profile::RendezvousConfig, rdv::device_approval::Ulid};
use serde::Deserialize;

const MAX_ROWS: usize = 50;
const MAX_BYTES: usize = 36_864;
const MAX_ENCODED: usize = MAX_BYTES * 4 / 3;
const MAX_REPLY: usize = MAX_ROWS * (MAX_ENCODED + 512);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CarriedStatement {
    #[serde(rename = "request_id")]
    _request_id: String,
    from_device_id: String,
    statement: String,
    created_at_ms: fed_core::rdv::DecimalString,
}

/// Fetch opaque bundles. The caller must determine their authority from the
/// contents it can verify, not from the surrounding service metadata.
pub async fn fetch(config: &RendezvousConfig, bearer: &str) -> Result<Vec<Vec<u8>>, ApprovalError> {
    let url = device_route_url(&config.control_url, "/v1/device/statements")
        .ok_or(ApprovalError::InvalidReply)?;
    let mut response = single_attempt_client()?
        .get(url)
        .bearer_auth(bearer)
        .send()
        .await
        .map_err(|_| ApprovalError::Transport)?;
    // Accounts without the feature do not have this route.
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if response.status() != reqwest::StatusCode::OK {
        let status = response.status().as_u16();
        let header = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|seconds| seconds.to_str().ok())
            .and_then(|seconds| seconds.parse().ok());
        let body = read_bounded_json(&mut response, 4096)
            .await
            .ok()
            .and_then(|body| body.get("retry_after_s")?.as_u64());
        return Err(ApprovalError::Refused(Refusal {
            status,
            code: "statements_unavailable",
            retry_after_s: header.max(body),
        }));
    }
    let mut data = read_bounded_json(&mut response, MAX_REPLY).await?;
    let rows = data
        .get_mut("statements")
        .and_then(serde_json::Value::as_array_mut)
        .filter(|rows| rows.len() <= MAX_ROWS)
        .ok_or(ApprovalError::InvalidReply)?;
    Ok(rows
        .iter_mut()
        .filter_map(|row| {
            let CarriedStatement {
                _request_id,
                from_device_id,
                statement,
                created_at_ms,
            } = serde_json::from_value(std::mem::take(row)).ok()?;
            if statement.is_empty()
                || statement.len() > MAX_ENCODED
                || _request_id.parse::<Ulid>().is_err()
                || from_device_id
                    .parse::<fed_core::rdv::device_approval::X25519PublicKey>()
                    .is_err()
                || created_at_ms.parse_u64().is_err()
            {
                return None;
            }
            URL_SAFE_NO_PAD.decode(statement).ok()
        })
        .collect())
}
