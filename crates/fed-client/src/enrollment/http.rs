use fed_core::rdv::{
    approval_wire::{
        parse_certified_enrollment, parse_enrollment_success, CertifiedEnrollment,
        ACCOUNT_KEY_HEADER,
    },
    EnrollRequest, MessageError, MAX_LAN_CANDIDATES, MAX_PUBLIC_CANDIDATES, MAX_REGISTRY_DEVICES,
    MAX_RELAY_CANDIDATES,
};
use reqwest::{Client, Response, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use tokio::time::{sleep, Instant};

use super::{invalid, EnrollmentError, TerminalReason};
use crate::internet::http_client_builder;

const MAX_REPLY_BODY: usize = 64 * 1024;
/// How long to repeat an enrollment whose answer was lost.
const LOST_ANSWER_LIMIT: Duration = Duration::from_secs(45);
// Allow for addresses, decimal timestamps and JSON keys on every candidate,
// plus device metadata per row and the signed envelope and credential once.
const CANDIDATE_REPLY_BYTES: usize = 256;
const DEVICE_REPLY_BYTES: usize = 4 * 1024
    + (MAX_LAN_CANDIDATES + MAX_PUBLIC_CANDIDATES + MAX_RELAY_CANDIDATES) * CANDIDATE_REPLY_BYTES;
const MAX_ACTIVE_REPLY_BODY: usize = MAX_REPLY_BODY + MAX_REGISTRY_DEVICES * DEVICE_REPLY_BYTES;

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
    ask_for_certificate: bool,
    device_copy: Option<crate::device_copy::DeviceCopy>,
}

#[derive(Debug)]
pub(super) struct StartFailure {
    pub(super) error: EnrollmentError,
    pub(super) same_key: Option<crate::device_copy::SameKeyReplacement>,
    cleanup: RefusedKeyCleanup,
    /// Set if the service hasn't answered the request itself: the shortest wait
    /// before it can be sent again.
    ask_again_after: Option<Duration>,
}

#[derive(Debug, Clone, Copy)]
enum RefusedKeyCleanup {
    Never,
    FirstAttempt,
    Always,
}

impl StartFailure {
    pub(super) fn can_discard_key(&self, earlier_submission: bool) -> bool {
        match self.cleanup {
            RefusedKeyCleanup::Never => false,
            RefusedKeyCleanup::FirstAttempt => !earlier_submission,
            RefusedKeyCleanup::Always => true,
        }
    }

    /// The same request was sent before, and that answer didn't arrive or was "not now". The
    /// service may have acted on it, so a refusal that only speaks for a first attempt proves
    /// nothing any more.
    fn of_a_repeat(self) -> Self {
        Self {
            cleanup: match self.cleanup {
                RefusedKeyCleanup::FirstAttempt => RefusedKeyCleanup::Never,
                other => other,
            },
            ..self
        }
    }
}

impl From<EnrollmentError> for StartFailure {
    fn from(error: EnrollmentError) -> Self {
        Self {
            ask_again_after: matches!(error, EnrollmentError::Transport(_))
                .then_some(Duration::ZERO),
            error,
            same_key: None,
            cleanup: RefusedKeyCleanup::Never,
        }
    }
}

impl Http {
    pub(super) fn new(
        control_url: &str,
        allow_insecure_http: bool,
    ) -> Result<Self, EnrollmentError> {
        let base = control_base(control_url)?;
        if !(base.scheme() == "https" || (allow_insecure_http && base.scheme() == "http")) {
            return Err(invalid(
                "enrollment requires HTTPS unless development HTTP is enabled",
            ));
        }
        Ok(Self {
            base,
            ask_for_certificate: false,
            device_copy: None,
            client: http_client_builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(invalid)?,
        })
    }

    /// Whether each request whose answer can have the account's signing key also
    /// asks for that key's certificate. The service sends it only then.
    pub(super) fn asking_for_certificate(mut self, ask: bool) -> Self {
        self.ask_for_certificate = ask;
        self
    }

    pub(super) fn with_device_copy(mut self, copy: Option<crate::device_copy::DeviceCopy>) -> Self {
        self.device_copy = copy;
        self
    }

    /// Submit the proofs. The service answers the same request in the same way,
    /// so it's sent again if the answer was lost or the service was busy.
    pub(super) async fn enroll(
        &self,
        bearer: &str,
        dev_secret: Option<&str>,
        request: &EnrollRequest,
    ) -> Result<(CertifiedEnrollment, u64), StartFailure> {
        let parse: fn(&[u8]) -> Result<CertifiedEnrollment, MessageError> =
            if self.ask_for_certificate {
                parse_certified_enrollment
            } else {
                |raw| {
                    parse_enrollment_success(raw).map(|reply| CertifiedEnrollment {
                        reply,
                        certificate: None,
                    })
                }
            };
        let give_up = Instant::now() + LOST_ANSWER_LIMIT;
        let mut pause = Duration::from_secs(1);
        let mut repeats = false;
        loop {
            let result = self
                .start_request(
                    "v1/device/enroll",
                    bearer,
                    dev_secret,
                    request,
                    parse,
                    "enrollment",
                )
                .await;
            let wait = result.as_ref().err().and_then(|it| it.ask_again_after);
            let Some(wait) = wait else {
                return result.map_err(|failure| {
                    if repeats {
                        failure.of_a_repeat()
                    } else {
                        failure
                    }
                });
            };
            pause = pause.max(wait);
            if Instant::now() + pause > give_up {
                return result;
            }
            sleep(pause).await;
            pause *= 2;
            repeats = true;
        }
    }

    pub(super) async fn start_request<T: Serialize, R>(
        &self,
        path: &str,
        bearer: &str,
        dev_secret: Option<&str>,
        body: &T,
        parse: fn(&[u8]) -> Result<R, MessageError>,
        stage: &'static str,
    ) -> Result<(R, u64), StartFailure> {
        let url = self.base.join(path).map_err(invalid)?;
        let mut request = self.client.post(url).bearer_auth(bearer).json(body);
        if let Some(secret) = dev_secret {
            request = request.header("x-dev-enroll-secret", secret);
        }
        if let Some(copy) = &self.device_copy {
            request = request.header(crate::device_copy::HEADER, copy.value());
        }
        let is_enroll = stage == "enrollment";
        if is_enroll && self.ask_for_certificate {
            request = request.header(ACCOUNT_KEY_HEADER, "1");
        }
        let response = request
            .send()
            .await
            .map_err(|error| EnrollmentError::unreachable(&error))?;
        let status = response.status();
        if status == StatusCode::UPGRADE_REQUIRED {
            return Err(EnrollmentError::AppTooOld.into());
        }
        let retry = retry_after(&response);
        let limit = if status.is_success() && is_enroll {
            MAX_ACTIVE_REPLY_BODY
        } else {
            MAX_REPLY_BODY
        };
        // The hosted parser, proof and metadata checks return 400 before
        // saving any request. A later refusal can follow a save: the hosted
        // account-do-approval.ts repair path can install even after a 429
        // backlog_capacity. An auth_failed 401 proves nothing about an
        // earlier POST on the same challenge.
        let early_cleanup = if is_enroll && status.as_u16() == 400 {
            RefusedKeyCleanup::Always
        } else {
            RefusedKeyCleanup::Never
        };
        let bytes = match read_body(response, limit).await {
            Err(EnrollmentError::Invalid(_)) if passes(status) => Vec::new(),
            other => other.map_err(|error| StartFailure {
                cleanup: early_cleanup,
                ..error.into()
            })?,
        };
        if !status.is_success() {
            let body = fed_core::strict_json::parse(&bytes).ok();
            let fields = body.as_ref().and_then(Value::as_object);
            let code = fields.and_then(|map| map.get("error")?.as_str());
            let message = fields.and_then(|map| map.get("message"));
            let status = status.as_u16();
            if let Some(error) = body
                .as_ref()
                .and_then(|body| classify_deletion_refusal(status, body, is_enroll))
            {
                return Err(error.into());
            }
            let cleanup = if is_enroll
                && status == 401
                && code == Some("auth_failed")
                && message.is_none_or(Value::is_string)
            {
                RefusedKeyCleanup::FirstAttempt
            } else {
                early_cleanup
            };
            let named = fields.and_then(|map| map.get("retry_after_s")?.as_u64());
            let named = retry.max(named.unwrap_or(0));
            // Only a 503 that names a wait means "not now".
            let wait = (retry > 0 && status == 503).then(|| Duration::from_secs(retry));
            return Err(StartFailure {
                ask_again_after: wait,
                same_key: body.as_ref().and_then(|body| {
                    crate::device_copy::SameKeyReplacement::from_sign_in_refusal(status, body)
                }),
                error: EnrollmentError::StartRefusal {
                    stage,
                    status,
                    code: code.filter(|code| is_error_code(code)).map(str::to_owned),
                    retry: (named > 0 && matches!(status, 429 | 503))
                        .then(|| Duration::from_secs(named)),
                },
                cleanup,
            });
        }
        let value = parse(&bytes).map_err(|error| {
            invalid(format!(
                "enroll {stage} response was invalid: {}",
                unreadable(error)
            ))
        })?;
        Ok((value, retry))
    }

    pub(super) async fn request<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> Result<Reply<T>, EnrollmentError> {
        let url = self.base.join(path).map_err(invalid)?;
        let collects = body.is_some() && path.ends_with("/collect");
        let mut request = match body {
            Some(body) => self.client.post(url).json(body),
            None => self.client.get(url),
        };
        if collects && self.ask_for_certificate {
            request = request.header(ACCOUNT_KEY_HEADER, "1");
        }
        let response = request
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|error| EnrollmentError::unreachable(&error))?;
        let retry = retry_after(&response);
        let status = response.status();
        if status == StatusCode::UPGRADE_REQUIRED {
            return Err(EnrollmentError::AppTooOld);
        }
        let limit = if status.is_success() && collects {
            MAX_ACTIVE_REPLY_BODY
        } else {
            MAX_REPLY_BODY
        };
        let raw = match read_body(response, limit).await {
            Err(EnrollmentError::Invalid(_)) if passes(status) => Vec::new(),
            other => other?,
        };
        let value = fed_core::strict_json::parse(&raw).map_err(|error| invalid(unreadable(error)));
        if !status.is_success() {
            // The text beside the code and members that this version doesn't know change
            // nothing about which refusal it is.
            #[derive(Deserialize)]
            struct Refusal {
                error: String,
                retry_after_s: Option<u64>,
            }
            let refusal = value.and_then(|value| {
                if let Some(error) = classify_deletion_refusal(status.as_u16(), &value, false) {
                    return Err(error);
                }
                serde_json::from_value(value).map_err(|error| invalid(unreadable(error)))
            });
            let refusal = match refusal {
                Err(EnrollmentError::Invalid(_)) if passes(status) => Refusal {
                    error: String::new(),
                    retry_after_s: None,
                },
                other => other?,
            };
            return Err(EnrollmentError::Refusal {
                code: if is_error_code(&refusal.error) {
                    refusal.error
                } else {
                    "unknown".into()
                },
                status: status.as_u16(),
                retry: retry.max(refusal.retry_after_s.unwrap_or(0)),
            });
        }
        let value = value?;
        Ok(Reply {
            value: serde_json::from_value(value).map_err(|error| invalid(unreadable(error)))?,
            retry,
        })
    }
}

pub(crate) fn classify_deletion_refusal(
    status: u16,
    body: &Value,
    registering: bool,
) -> Option<EnrollmentError> {
    let (reason, message) = match (status, body["error"].as_str()) {
        (403, Some("account_deleted")) => {
            (TerminalReason::AccountDeleted, "the account was deleted")
        }
        (409, Some("account_deletion_pending")) if registering => (
            TerminalReason::AccountDeletionPending,
            "the account is awaiting deletion",
        ),
        _ => return None,
    };
    Some(EnrollmentError::Terminal {
        reason,
        message: message.into(),
    })
}

/// Whether trying again later can help. The status alone decides this: a proxy in front of
/// the service answers with a page of its own when the service is away.
fn passes(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

impl EnrollmentError {
    /// The failed connection of a request, with whose fault it was.
    pub(crate) fn unreachable(error: &reqwest::Error) -> Self {
        Self::Transport(cortexkit_tls::fault(error))
    }
}

async fn read_body(mut response: Response, limit: usize) -> Result<Vec<u8>, EnrollmentError> {
    let too_large = || invalid(format!("enrollment response exceeds {limit} bytes"));
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(too_large());
    }
    let mut raw = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| EnrollmentError::unreachable(&error))?
    {
        if chunk.len() > limit - raw.len() {
            return Err(too_large());
        }
        raw.extend_from_slice(&chunk);
    }
    Ok(raw)
}

fn is_error_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// What is wrong with a reply, without its text: serde quotes the value that it didn't expect,
/// and that could be a token. The name of a missing member is our own.
fn unreadable(error: impl ToString) -> String {
    let error = error.to_string();
    match error
        .strip_prefix("missing field `")
        .and_then(|rest| rest.split_once('`'))
    {
        Some((name, _)) => format!("the service's reply has no `{name}`"),
        None => "the service's reply can't be read".into(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[test]
    fn enrollment_http_requires_an_explicit_development_opt_in() {
        assert!(Http::new("http://127.0.0.1", false).is_err());
        assert!(Http::new("http://127.0.0.1", true).is_ok());
        assert!(Http::new("ftp://127.0.0.1", true).is_err());
        assert!(Http::new("https://enrollment.example", false).is_ok());
    }

    async fn with_reply(status: &str, body: String) -> Http {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http = Http::new(&format!("http://{}", listener.local_addr().unwrap()), true).unwrap();
        let header =
            format!("HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut length = 0;
            loop {
                let mut line = String::new();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(raw) = line.strip_prefix("content-length:") {
                    length = raw.trim().parse::<usize>().unwrap();
                }
            }
            socket.read_exact(&mut vec![0; length]).await.unwrap();
            socket.write_all(header.as_bytes()).await.unwrap();
            for chunk in body.as_bytes().chunks(4096) {
                let mut encoded = format!("{:x}\r\n", chunk.len()).into_bytes();
                encoded.extend_from_slice(chunk);
                encoded.extend_from_slice(b"\r\n");
                if socket.write_all(&encoded).await.is_err() {
                    return;
                }
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
        });
        http
    }

    #[tokio::test]
    async fn enrollment_http_caps_streaming_responses_at_their_endpoint_budgets() {
        // The quotes make each chunked response exactly one byte over budget.
        let oversized_body = |limit| format!("\"{}\"", "a".repeat(limit - 1));
        let size_error = |limit| format!("enrollment response exceeds {limit} bytes");
        let http = with_reply("200 OK", oversized_body(MAX_ACTIVE_REPLY_BODY)).await;
        let result = http
            .enroll(
                "test-bearer",
                None,
                &EnrollRequest {
                    challenge_id: "test".into(),
                    ed25519_sig_hex: String::new(),
                    x25519_proof_hex: String::new(),
                    rotation_sig_hex: None,
                },
            )
            .await
            .map_err(|failure| failure.error);
        assert!(
            matches!(result, Err(EnrollmentError::Invalid(ref message)) if *message == size_error(MAX_ACTIVE_REPLY_BODY)),
            "{result:?}"
        );
        for (path, body, limit) in [
            ("test-status", None, MAX_REPLY_BODY),
            (
                "test-enrollment/collect",
                Some(&Value::Null),
                MAX_ACTIVE_REPLY_BODY,
            ),
        ] {
            let http = with_reply("200 OK", oversized_body(limit)).await;
            let result = http
                .request::<Value>(path, "test-bearer", body)
                .await
                .map(|reply| reply.value);
            assert!(
                matches!(result, Err(EnrollmentError::Invalid(ref message)) if *message == size_error(limit)),
                "{path}: unexpected response: {result:?}"
            );
        }
    }

    /// The status alone says it, and a new device isn't sent again.
    #[tokio::test]
    async fn an_app_that_is_too_old_hears_it_at_every_step_of_joining() {
        for body in [r#"{"error":"client_too_old"}"#, "not JSON"] {
            let http = with_reply("426 Upgrade Required", body.into()).await;
            let request = EnrollRequest {
                challenge_id: "test".into(),
                ed25519_sig_hex: String::new(),
                x25519_proof_hex: String::new(),
                rotation_sig_hex: None,
            };
            let failure = http
                .enroll("test-bearer", None, &request)
                .await
                .unwrap_err();
            assert!(matches!(failure.error, EnrollmentError::AppTooOld));
            assert!(failure.ask_again_after.is_none());

            let http = with_reply("426 Upgrade Required", body.into()).await;
            let polled = http
                .request::<Value>("test-status", "test-bearer", None)
                .await;
            assert!(matches!(polled, Err(EnrollmentError::AppTooOld)));
        }
    }

    /// Every message here can end up in a log or on a screen, and the service's text could
    /// repeat the token that was sent to it, or hold the new one.
    #[tokio::test]
    async fn an_error_about_a_reply_never_repeats_its_text() {
        #[derive(Debug, Deserialize)]
        struct Collected {
            _device_token: String,
            _seq: u64,
        }
        let refused = |code: &str| format!("device approval refused: {code} (HTTP 409)");
        let cannot_read = "the service's reply can't be read".to_owned();
        for (status, body, expected) in [
            (
                "409 Conflict",
                r#"{"error":"device_pending"}"#,
                refused("device_pending"),
            ),
            (
                "409 Conflict",
                r#"{"error":"test-bearer"}"#,
                refused("unknown"),
            ),
            (
                "409 Conflict",
                r#"{"error":["test-bearer"]}"#,
                cannot_read.clone(),
            ),
            (
                "409 Conflict",
                r#"{"error":"x","message":"no test-bearer","test-bearer":1}"#,
                refused("x"),
            ),
            (
                "200 OK",
                r#"{"_device_token":"a","_seq":"test-bearer"}"#,
                cannot_read.clone(),
            ),
            (
                "200 OK",
                r#"{"test-bearer":1,"test-bearer":2}"#,
                cannot_read.clone(),
            ),
            ("200 OK", "test-bearer", cannot_read),
            (
                "200 OK",
                r#"{"_device_token":"test-bearer"}"#,
                "the service's reply has no `_seq`".into(),
            ),
        ] {
            let http = with_reply(status, body.into()).await;
            let result = http.request::<Collected>("test-status", "test-bearer", None);
            let error = result.await.map(|reply| reply.value).unwrap_err();
            assert_eq!(error.to_string(), expected, "{body}");
            assert!(!format!("{error:?}").contains("test-bearer"), "{error:?}");
        }
    }

    #[tokio::test]
    async fn a_start_refusal_says_how_long_the_service_asks_to_wait() {
        for (status, body, expected) in [
            // The cooldown after a declined request comes in the body alone.
            (
                "429 Too Many Requests",
                r#"{"error":"enrollment_cooldown","retry_after_s":86400}"#,
                Some(86_400),
            ),
            (
                "429 Too Many Requests\r\nRetry-After: 60",
                r#"{"error":"rate_limited"}"#,
                Some(60),
            ),
            (
                "503 Service Unavailable\r\nRetry-After: 60",
                r#"{"error":"approval_unavailable","retry_after_s":90}"#,
                Some(90),
            ),
            (
                "429 Too Many Requests",
                r#"{"error":"pending_limit"}"#,
                None,
            ),
            (
                "429 Too Many Requests",
                r#"{"error":"pending_limit","retry_after_s":"soon"}"#,
                None,
            ),
            (
                "409 Conflict\r\nRetry-After: 60",
                r#"{"error":"enroll_limit","retry_after_s":60}"#,
                None,
            ),
        ] {
            let http = with_reply(status, body.into()).await;
            let refused = http
                .start_request(
                    "v1/device/enroll",
                    "test-token",
                    None,
                    &Value::Null,
                    |_| Ok(()),
                    "enrollment",
                )
                .await
                .map_err(|failure| failure.error);
            let Err(EnrollmentError::StartRefusal { retry, .. }) = refused else {
                panic!("expected a refusal of {body}");
            };
            assert_eq!(retry, expected.map(Duration::from_secs), "{status}: {body}");
        }
    }

    #[tokio::test]
    async fn a_start_refusal_keeps_only_a_well_formed_error_code() {
        let long = "a".repeat(64);
        for (body, expected) in [
            (
                r#"{"error":"auth_failed","message":"no test-bearer"}"#.to_owned(),
                Some("auth_failed"),
            ),
            (format!(r#"{{"error":"{long}"}}"#), Some(long.as_str())),
            (format!(r#"{{"error":"{long}a"}}"#), None),
            (r#"{"error":""}"#.into(), None),
            (r#"{"error":"test-bearer"}"#.into(), None),
            (r#"{"error":"Refused"}"#.into(), None),
            (r#"{"error":7,"message":"test-bearer"}"#.into(), None),
            ("test-bearer".into(), None),
        ] {
            let http = with_reply("403 Forbidden", body.clone()).await;
            let result = http
                .enroll(
                    "test-bearer",
                    None,
                    &EnrollRequest {
                        challenge_id: "test".into(),
                        ed25519_sig_hex: String::new(),
                        x25519_proof_hex: String::new(),
                        rotation_sig_hex: None,
                    },
                )
                .await
                .map_err(|failure| failure.error);
            let Err(error) = result else {
                panic!("expected a refusal of {body}");
            };
            assert!(
                matches!(&error, EnrollmentError::StartRefusal { code, .. } if code.as_deref() == expected),
                "{body}: {error:?}"
            );
            for text in [format!("{error}"), format!("{error:?}")] {
                assert!(!text.contains("test-bearer"), "{text}");
            }
        }
    }
}
