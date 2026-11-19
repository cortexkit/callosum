use fed_core::rdv::{
    approval_wire::{parse_enrollment_success, EnrollmentSuccess},
    EnrollRequest, MessageError,
};
use reqwest::{Client, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

use super::{invalid, EnrollmentError};

pub(super) fn control_base(control_url: &str) -> Result<Url, EnrollmentError> {
    let mut url = Url::parse(control_url)
        .map_err(|error| invalid(format!("invalid --control-url '{control_url}': {error}")))?;
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

pub(super) struct Reply<T> {
    pub(super) value: T,
    pub(super) retry: u64,
}

pub(super) struct Http {
    client: Client,
    base: Url,
}

impl Http {
    pub(super) fn new(control_url: &str) -> Result<Self, EnrollmentError> {
        Ok(Self {
            base: control_base(control_url)?,
            client: Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(invalid)?,
        })
    }

    pub(super) async fn enroll(
        &self,
        bearer: &str,
        dev_secret: Option<&str>,
        request: &EnrollRequest,
    ) -> Result<(EnrollmentSuccess, u64), EnrollmentError> {
        self.start_request(
            "v1/device/enroll",
            bearer,
            dev_secret,
            request,
            parse_enrollment_success,
            "enrollment",
        )
        .await
    }

    pub(super) async fn start_request<T: Serialize, R>(
        &self,
        path: &str,
        bearer: &str,
        dev_secret: Option<&str>,
        body: &T,
        parse: fn(&[u8]) -> Result<R, MessageError>,
        stage: &'static str,
    ) -> Result<(R, u64), EnrollmentError> {
        let url = self.base.join(path).map_err(invalid)?;
        let mut request = self.client.post(url).bearer_auth(bearer).json(body);
        if let Some(secret) = dev_secret {
            request = request.header("x-dev-enroll-secret", secret);
        }
        let response = request.send().await.map_err(|_| {
            if stage == "enrollment" {
                invalid("enrollment transport failed; no device credential was written")
            } else {
                invalid("enroll challenge request failed")
            }
        })?;
        let status = response.status();
        let retry = retry_after(&response);
        let bytes = response
            .bytes()
            .await
            .map_err(|_| invalid(format!("could not read enroll {stage} response")))?;
        if !status.is_success() {
            #[derive(Deserialize)]
            struct Refusal {
                error: String,
                message: String,
            }
            let detail = match serde_json::from_slice::<Refusal>(&bytes) {
                Ok(body) => format!(
                    "{{\"error\":\"{}\",\"message\":\"{}\"}}",
                    body.error, body.message
                ),
                Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
            };
            return Err(EnrollmentError::StartRefusal {
                stage,
                status: status.as_u16(),
                detail,
            });
        }
        let value = parse(&bytes)
            .map_err(|error| invalid(format!("enroll {stage} response was invalid: {error}")))?;
        Ok((value, retry))
    }

    pub(super) async fn request<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> Result<Reply<T>, EnrollmentError> {
        let url = self.base.join(path).map_err(invalid)?;
        let request = match body {
            Some(body) => self.client.post(url).json(body),
            None => self.client.get(url),
        };
        let mut response = request
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|_| EnrollmentError::Transport)?;
        let retry = retry_after(&response);
        let status = response.status();
        let mut raw = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| EnrollmentError::Transport)?
        {
            if chunk.len() > 1024 * 1024 - raw.len() {
                return Err(invalid("response exceeds 1 MiB"));
            }
            raw.extend_from_slice(&chunk);
        }
        let value = fed_core::strict_json::parse(&raw).map_err(invalid)?;
        if !status.is_success() {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Refusal {
                error: String,
                retry_after_s: Option<u64>,
            }
            let refusal: Refusal = serde_json::from_value(value).map_err(invalid)?;
            return Err(EnrollmentError::Refusal {
                code: refusal.error,
                status: status.as_u16(),
                retry: retry.max(refusal.retry_after_s.unwrap_or(0)),
            });
        }
        Ok(Reply {
            value: serde_json::from_value(value).map_err(invalid)?,
            retry,
        })
    }
}

fn retry_after(response: &reqwest::Response) -> u64 {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}
