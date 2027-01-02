use super::*;
use crate::cli::enrollment::{enrollment_key_path, enrollment_transition_path, push_seal_key_path};
use crate::rdv_control::{write_credential, RendezvousCredential};
use crate::rdv_pending::{self, PendingEnrollment};
use cortexkit_fed_client::enrollment::{test_probes, EnrollmentOutcome};
use fed_core::identity::PushSealKeypair;
use fed_core::rdv::{AccountSigningKeyPin, EnrollRequest, EnrollmentResponse};

fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn install_fixture(
    secrets: Arc<crate::secret_source::SecretSource>,
    key: &Path,
    response: EnrollmentResponse,
    public: &str,
) -> Result<(), CliError> {
    test_runtime()
        .block_on(
            super::super::enrollment::client(secrets, key)
                .install(response, Some(public.to_owned())),
        )
        .map_err(super::super::enrollment::cli_error)
}

use test_probes::poll_delay as delay;

fn wait_with(
    credential: &Path,
    device: &DeviceKeypair,
    mut pending: PendingEnrollment,
    retry: u64,
    mut sleep: impl FnMut(Duration),
    mut install: impl FnMut(ActiveEnrollment, &PendingEnrollment) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let secrets =
        crate::secret_source::SecretSource::for_test(credential, Arc::new(device.clone())).unwrap();
    let client =
        super::super::enrollment::client(secrets, &credential.with_file_name("device.key"))
            .with_insecure_http(true);
    let runtime = test_runtime();
    let mut next = delay(0, retry, rand::random_range(48..=72));
    let mut errors = 0;
    loop {
        sleep(next);
        match runtime
            .block_on(test_probes::poll_once(&client, &mut pending, errors))
            .map_err(super::super::enrollment::cli_error)?
        {
            test_probes::Poll::Ready(active) => {
                install(*active, &pending)?;
                return rdv_pending::delete(credential).map_err(cli_error);
            }
            test_probes::Poll::Waiting(EnrollmentOutcome::Pending {
                retry_after_s,
                poll_errors,
                ..
            }) => {
                next = Duration::from_secs(retry_after_s);
                errors = poll_errors;
            }
            test_probes::Poll::Waiting(EnrollmentOutcome::Active { .. }) => unreachable!(),
        }
    }
}
use ed25519_dalek::{Signature, VerifyingKey};
use fed_core::rdv::{AccountSigningKeyPair, DecimalString, RawSignedEnvelope};
use std::{
    collections::VecDeque,
    io::{BufReader, Cursor},
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
};

#[test]
fn card_time_formats_epoch_in_utc_minutes() {
    assert_eq!(card_time_utc("0"), "1970-01-01 00:00 UTC");
    assert_eq!(card_time_utc("59999"), "1970-01-01 00:00 UTC");
    assert_eq!(card_time_utc("60000"), "1970-01-01 00:01 UTC");
}

#[test]
fn card_time_formats_a_gregorian_leap_day() {
    assert_eq!(card_time_utc("951782400000"), "2000-02-29 00:00 UTC");
    assert_eq!(card_time_utc("951827640000"), "2000-02-29 12:34 UTC");
}

#[test]
fn card_time_formats_year_boundaries_and_modern_dates() {
    assert_eq!(card_time_utc("946684740000"), "1999-12-31 23:59 UTC");
    assert_eq!(card_time_utc("946684800000"), "2000-01-01 00:00 UTC");
    assert_eq!(card_time_utc("1793109900000"), "2026-10-27 14:05 UTC");
}

#[test]
fn card_time_preserves_unparseable_server_values() {
    for raw in ["", "not-a-time", "-1", " 0 ", "18446744073709551616"] {
        assert_eq!(card_time_utc(raw), raw);
    }
}

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const CHALLENGE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct Dir(
    PathBuf,
    std::sync::OnceLock<Arc<crate::secret_source::SecretSource>>,
);
impl Dir {
    fn new() -> Self {
        let path = std::env::current_dir()
            .unwrap()
            .join("target/scratch")
            .join(format!("approval-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self(path, Default::default())
    }
    fn source_with(&self, device: Arc<DeviceKeypair>) -> Arc<crate::secret_source::SecretSource> {
        self.1
            .get_or_init(|| {
                crate::secret_source::SecretSource::for_test(&self.credential(), device).unwrap()
            })
            .clone()
    }
    fn secrets(&self) -> Arc<crate::secret_source::SecretSource> {
        if let Some(source) = self.1.get() {
            return source.clone();
        }
        let device = DeviceKeypair::load(&self.0.join("device.key")).unwrap();
        self.source_with(Arc::new(device))
    }
    fn credential(&self) -> PathBuf {
        self.0.join("credential.json")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Request {
    method: String,
    path: String,
    authorization: Option<String>,
    asks_for_certificate: bool,
    body: Value,
}
type RequestCheck = Box<dyn FnOnce(&Request) + Send>;
struct Step {
    method: &'static str,
    path: String,
    bearer: Option<&'static str>,
    status: u16,
    body: Value,
    raw_body: Option<String>,
    retry: Option<u64>,
    last_approver: Option<String>,
    check: Option<RequestCheck>,
    disconnect: bool,
}
impl Step {
    fn get(path: &str, body: impl serde::Serialize) -> Self {
        Self::post(path, body).method("GET")
    }
    fn post(path: &str, body: impl serde::Serialize) -> Self {
        Self {
            method: "POST",
            path: path.into(),
            bearer: Some("enrollment-secret"),
            status: 200,
            body: serde_json::to_value(body).unwrap(),
            raw_body: None,
            retry: None,
            last_approver: None,
            check: None,
            disconnect: false,
        }
    }
    fn method(mut self, method: &'static str) -> Self {
        self.method = method;
        self
    }
    fn bearer(mut self, token: Option<&'static str>) -> Self {
        self.bearer = token;
        self
    }
    fn check(mut self, check: impl FnOnce(&Request) + Send + 'static) -> Self {
        self.check = Some(Box::new(check));
        self
    }
    fn refusal(mut self, status: u16, code: &str) -> Self {
        self.status = status;
        self.body = json!({"error":code});
        self
    }
    fn retry(mut self, retry: u64) -> Self {
        self.retry = Some(retry);
        self
    }
    fn last_approver(mut self, value: &str) -> Self {
        self.last_approver = Some(value.to_owned());
        self
    }
}

struct Server {
    url: String,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<usize>>,
}
impl Server {
    fn new(steps: Vec<Step>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let join = thread::spawn(move || {
            let mut steps: VecDeque<_> = steps.into();
            let mut count = 0;
            while !done.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                // Windows inherits the listener's nonblocking mode on accept;
                // the scripted HTTP reader below uses blocking std I/O.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let parts: Vec<_> = first.split_whitespace().collect();
                let mut length = 0;
                let mut authorization = None;
                let mut asks_for_certificate = false;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse::<usize>().unwrap();
                        }
                        if name.eq_ignore_ascii_case("authorization") {
                            authorization = Some(value.trim().to_string());
                        }
                        if name.eq_ignore_ascii_case("ck-account-key") {
                            assert_eq!(value.trim(), "1");
                            asks_for_certificate = true;
                        }
                    }
                }
                let mut raw = vec![0; length];
                reader.read_exact(&mut raw).unwrap();
                let request = Request {
                    method: parts[0].into(),
                    path: parts[1].into(),
                    authorization,
                    asks_for_certificate,
                    body: if raw.is_empty() {
                        Value::Null
                    } else {
                        serde_json::from_slice(&raw).unwrap()
                    },
                };
                count += 1;
                let step = steps
                    .pop_front()
                    .expect("unexpected HTTP request; action must send nothing after refusal");
                assert_eq!(request.method, step.method);
                assert_eq!(request.path, step.path);
                assert_eq!(
                    request.authorization,
                    step.bearer.map(|s| format!("Bearer {s}"))
                );
                if step.method == "GET" {
                    assert_eq!(request.body, Value::Null, "GET has no body");
                }
                if let Some(check) = step.check {
                    check(&request);
                }
                if step.disconnect {
                    continue;
                }
                let body = step
                    .raw_body
                    .unwrap_or_else(|| serde_json::to_string(&step.body).unwrap());
                let retry = step
                    .retry
                    .map(|n| format!("Retry-After: {n}\r\n"))
                    .unwrap_or_default();
                let last_approver = step
                    .last_approver
                    .map(|value| format!("CK-Last-Approver: {value}\r\n"))
                    .unwrap_or_default();
                write!(stream, "HTTP/1.1 {} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{retry}{last_approver}\r\n{body}", step.status, body.len()).unwrap();
            }
            assert!(
                steps.is_empty(),
                "{} scripted routes were not reached",
                steps.len()
            );
            count
        });
        Self {
            url,
            stop,
            join: Some(join),
        }
    }
    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::SeqCst);
        self.join.take().unwrap().join().unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            if !thread::panicking() {
                j.join().unwrap();
            }
        }
    }
}

fn view(device: &DeviceKeypair, state: &str) -> EnrollmentView {
    let x = device.public().to_hex();
    let ed = device.require_cloud_signing_key().unwrap().public_key_hex();
    EnrollmentView {
        enrollment_id: ID.into(),
        account: ACCOUNT.into(),
        roster: "rendezvous".into(),
        device_id: x.clone(),
        fingerprint: fingerprint_code("rendezvous", &x, &ed, Some(&x)).unwrap().0,
        ed25519_pubkey_hex: ed,
        x25519_pubkey_hex: Some(x),
        device_name: "Office computer".into(),
        platform: "linux".into(),
        signin_method: "email".into(),
        created_at_ms: "1000".into(),
        activate_after_ms: "172801000".into(),
        state: state.into(),
        state_version: "1".into(),
        installation_acknowledged: state == "active",
        access_ready: state == "active",
        automatic_hold: Some("coverage_incomplete".into()),
        predecessor: None,
        projection_failure: None,
        machine: None,
    }
}

fn pending(server: &Server, device: &DeviceKeypair) -> PendingEnrollment {
    PendingEnrollment {
        enrollment_token_issued_at_ms: None,
        enrollment: view(device, "pending"),
        enrollment_token: "enrollment-secret".into(),
        control_url: server.url.clone(),
        push_seal_pubkey_hex: Some("11".repeat(32)),
        join: false,
        add_computer_pin: None,
    }
}

fn status(view: &EnrollmentView) -> Value {
    json!({"enrollment":view,"retry_after_s":60})
}
fn path(suffix: &str) -> String {
    format!("/v1/device/enrollments/{ID}{suffix}")
}

fn p_challenge(v: &EnrollmentView, purpose: &str) -> PossessionChallenge {
    PossessionChallenge { purpose: purpose.into(), challenge_id: CHALLENGE.into(), nonce: NONCE.into(), expires_at_ms: "2000000000000".into(), account: v.account.clone(), lifecycle_generation: "0".into(),
        enrollment_id: v.enrollment_id.clone(), enrollment_version: v.state_version.clone(), target_approval_generation: "1".into(), owner_generation: "1".into(), target_roster: v.roster.clone(), target_device_id: v.device_id.clone(),
        target_approval_fingerprint: v.fingerprint.clone(), ed25519_pubkey_hex: v.ed25519_pubkey_hex.clone(), x25519_pubkey_hex: v.x25519_pubkey_hex.clone(), machine: v.machine.clone(),
        transcript: format!("ck-device-{purpose}-v1|account.cortexkit.io|{}|0|{}|{}|1|1|{}|{CHALLENGE}|{NONCE}|2000000000000", v.account, v.enrollment_id, v.state_version, v.fingerprint) }
}

fn active() -> ActiveEnrollment {
    let key = AccountSigningKeyPair::from_seed("account-key", [7; 32]);
    ActiveEnrollment {
        enrollment_id: ID.into(),
        device_token: enrollment_token(ACCOUNT, "installed"),
        token_expires_at_ms: DecimalString::from(2000000000000),
        account_signing_key: key.pin(),
        registry_snapshot: enrollment_snapshot(&key),
    }
}

fn enrollment_token(account: &str, token_id: &str) -> String {
    format!(
        "{}.seal",
        URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "account_id": account, "token_id": token_id,
            }))
            .unwrap()
        )
    )
}

fn enrollment_snapshot(key: &AccountSigningKeyPair) -> RawSignedEnvelope {
    let payload = json!({"type":"registry_snapshot","devices":[]});
    RawSignedEnvelope {
        key_id: key.key_id().into(),
        sig_hex: key.sign_value(&payload).unwrap(),
        payload,
    }
}

fn install_keys(dir: &Dir) -> (DeviceKeypair, PathBuf, String) {
    let device = DeviceKeypair::generate().unwrap();
    let path = dir.0.join("device.key");
    device.save(&path).unwrap();
    dir.source_with(Arc::new(DeviceKeypair::load(&path).unwrap()));
    let seal = PushSealKeypair::generate();
    let public = seal.public().to_hex();
    seal.save(&enrollment_key_path(&path, &public)).unwrap();
    (device, path, public)
}

fn write_enrollment_credential(dir: &Dir, account: &str, pin: AccountSigningKeyPin) {
    dir.secrets()
        .replace_for_test(RendezvousCredential {
            device_token: enrollment_token(account, "previous"),
            account_signing_key: pin,
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
            tombstones: Vec::new(),
        })
        .unwrap();
}

fn install_file_bytes(dir: &Dir) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    fs::read_dir(&dir.0)
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            // Compare credential, journal and key bytes; the managed test
            // database is stored separately in a subdirectory.
            if !path.is_file() {
                return None;
            }
            let bytes = fs::read(&path).unwrap();
            Some((path, bytes))
        })
        .collect()
}

#[test]
fn enrollment_refuses_changed_account_pin_without_writes() {
    let reply = active().into_credential_response();
    for old_pin in [
        AccountSigningKeyPin {
            key_id: "previous-key".into(),
            ..reply.account_signing_key.clone()
        },
        AccountSigningKeyPair::from_seed("account-key", [8; 32]).pin(),
        AccountSigningKeyPair::from_seed("previous-key", [8; 32]).pin(),
    ] {
        let dir = Dir::new();
        let (_device, path, public) = install_keys(&dir);
        write_enrollment_credential(&dir, ACCOUNT, old_pin.clone());
        fs::write(
            enrollment_transition_path(&dir.credential()),
            b"existing journal bytes\n",
        )
        .unwrap();
        let before = install_file_bytes(&dir);
        let error = install_fixture(dir.secrets(), &path, reply.clone(), &public).unwrap_err();
        assert_eq!(error.kind, CliErrorKind::AccountKeyMismatch);
        let message = error.to_string();
        assert!(message.contains("account_key_mismatch"));
        assert!(message.contains(&format!("{:?}", old_pin.key_id)));
        assert!(message.contains(&format!("{:?}", reply.account_signing_key.key_id)));
        assert!(message.contains("enrollment cannot reset the pin"));
        assert!(message.contains("ask for help at cortexkit.io/support"));
        assert!(!message.contains("accept-new-key"));
        assert_eq!(
            install_file_bytes(&dir),
            before,
            "credential and journal bytes must not change"
        );
    }
}

#[test]
fn enrollment_accepts_same_account_and_same_pin() {
    let dir = Dir::new();
    let (_device, path, public) = install_keys(&dir);
    let reply = active().into_credential_response();
    write_enrollment_credential(&dir, ACCOUNT, reply.account_signing_key.clone());
    install_fixture(dir.secrets(), &path, reply.clone(), &public).unwrap();
    let credential = dir.secrets().credential().unwrap();
    assert_eq!(credential.device_token, reply.device_token);
    assert_eq!(credential.account_signing_key, reply.account_signing_key);
    assert!(!enrollment_transition_path(&dir.credential()).exists());
    assert_eq!(
        PushSealKeypair::load(&push_seal_key_path(&path))
            .unwrap()
            .public()
            .to_hex(),
        public
    );
}

#[test]
fn enrollment_pins_fresh_for_a_different_account() {
    let dir = Dir::new();
    let (_device, path, public) = install_keys(&dir);
    let reply = active().into_credential_response();
    write_enrollment_credential(
        &dir,
        ID,
        AccountSigningKeyPair::from_seed("other-account", [8; 32]).pin(),
    );
    install_fixture(dir.secrets(), &path, reply.clone(), &public).unwrap();
    let credential = dir.secrets().credential().unwrap();
    assert_eq!(credential.device_token, reply.device_token);
    assert_eq!(credential.account_signing_key, reply.account_signing_key);
}

#[test]
fn enrollment_pins_fresh_without_a_readable_account_credential() {
    for previous in [
        None,
        Some(b"unreadable credential".as_slice()),
        Some(b"{}".as_slice()),
    ] {
        let dir = Dir::new();
        let (_device, path, public) = install_keys(&dir);
        if let Some(bytes) = previous {
            fs::write(dir.credential(), bytes).unwrap();
        }
        let reply = active().into_credential_response();
        install_fixture(dir.secrets(), &path, reply.clone(), &public).unwrap();
        let credential = dir.secrets().credential().unwrap();
        assert_eq!(credential.account_signing_key, reply.account_signing_key);
    }
}

#[test]
fn enrollment_refuses_bad_snapshot_signature_without_writes() {
    for existing in [false, true] {
        let dir = Dir::new();
        let (_device, path, public) = install_keys(&dir);
        let mut reply = active().into_credential_response();
        if existing {
            write_enrollment_credential(&dir, ACCOUNT, reply.account_signing_key.clone());
            fs::write(
                enrollment_transition_path(&dir.credential()),
                b"untouched journal",
            )
            .unwrap();
        }
        reply.registry_snapshot.sig_hex = "00".repeat(64);
        let before = install_file_bytes(&dir);
        let error = install_fixture(dir.secrets(), &path, reply, &public).unwrap_err();
        assert!(
            error.to_string().contains(
                "enrollment registry snapshot: signed payload signature verification failed"
            ),
            "{error}"
        );
        assert_eq!(
            install_file_bytes(&dir),
            before,
            "failed snapshot verification must write nothing"
        );
    }
}

#[test]
fn enrollment_pins_fresh_when_previous_token_claims_are_unreadable() {
    let dir = Dir::new();
    let (_device, path, public) = install_keys(&dir);
    write_enrollment_credential(
        &dir,
        ACCOUNT,
        AccountSigningKeyPair::from_seed("previous-key", [8; 32]).pin(),
    );
    dir.secrets()
        .update_for_test(|credential| {
            credential.device_token = "legacy-token".into();
            Ok(())
        })
        .unwrap();
    let reply = active().into_credential_response();
    install_fixture(dir.secrets(), &path, reply.clone(), &public).unwrap();
    assert_eq!(
        dir.secrets().credential().unwrap().account_signing_key,
        reply.account_signing_key
    );
}

#[test]
fn enrollment_refuses_unreadable_reply_account_without_writes() {
    let dir = Dir::new();
    let (_device, path, public) = install_keys(&dir);
    let mut reply = active().into_credential_response();
    reply.device_token = "not-a-device-token".into();
    let before = install_file_bytes(&dir);
    let error = install_fixture(dir.secrets(), &path, reply, &public).unwrap_err();
    assert!(error.to_string().contains("enrollment token account:"));
    assert_eq!(install_file_bytes(&dir), before);
}

#[test]
fn enrollment_refuses_snapshot_from_another_key_without_writes() {
    for key_id in ["another-account", "account-key"] {
        let dir = Dir::new();
        let (_device, path, public) = install_keys(&dir);
        let mut reply = active().into_credential_response();
        let other = AccountSigningKeyPair::from_seed(key_id, [9; 32]);
        reply.registry_snapshot = enrollment_snapshot(&other);
        let before = install_file_bytes(&dir);
        let error = install_fixture(dir.secrets(), &path, reply, &public).unwrap_err();
        assert!(
            error.to_string().contains("enrollment registry snapshot:"),
            "{error}"
        );
        assert_eq!(install_file_bytes(&dir), before);
    }
}

#[test]
fn enrollment_recovery_refuses_changed_pin_on_disk_without_writes() {
    let dir = Dir::new();
    let (_, path, public) = install_keys(&dir);
    let active_seal = PushSealKeypair::generate();
    active_seal.save(&push_seal_key_path(&path)).unwrap();
    let reply = active().into_credential_response();
    let journal = json!({
        "push_seal_pubkey_hex": public,
        "previous_push_seal_pubkey_hex": active_seal.public().to_hex(),
        "credential": {
            "device_token": reply.device_token,
            "account_signing_key": reply.account_signing_key,
            "device_joined": [], "acked_device_fingerprints": [], "tombstones": [],
        },
    });
    atomic_replace(
        &enrollment_transition_path(&dir.credential()),
        &serde_json::to_vec_pretty(&journal).unwrap(),
    )
    .unwrap();
    write_enrollment_credential(
        &dir,
        ACCOUNT,
        AccountSigningKeyPair::from_seed("new-local-pin", [8; 32]).pin(),
    );
    let before = install_file_bytes(&dir);
    let client = super::super::enrollment::client(dir.secrets(), &path);
    let error = test_runtime()
        .block_on(client.recover())
        .map_err(super::super::enrollment::cli_error)
        .unwrap_err();
    assert_eq!(error.kind, CliErrorKind::AccountKeyMismatch);
    assert_eq!(
        install_file_bytes(&dir),
        before,
        "recovery must preserve the credential, journal and sealing keys"
    );
}

#[test]
fn enrollment_recovery_releases_only_the_pending_install_it_completed() {
    for collected in [None, Some(CHALLENGE), Some(ID)] {
        let dir = Dir::new();
        let (device, path, public) = install_keys(&dir);
        let pending = PendingEnrollment {
            enrollment: view(&device, "pending"),
            enrollment_token: "enrollment-secret".into(),
            enrollment_token_issued_at_ms: None,
            control_url: "wss://rdv.example.invalid".into(),
            push_seal_pubkey_hex: Some(public.clone()),
            join: false,
            add_computer_pin: None,
        };
        rdv_pending::save(&dir.credential(), &pending).unwrap();
        let reply = active();
        let bearer = format!("{}.seal", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
            "account_id": ACCOUNT, "x25519_pubkey_hex": device.public().to_hex(), "token_id": CHALLENGE,
        })).unwrap()));
        let mut journal = json!({
            "push_seal_pubkey_hex": public,
            "credential": {
                "device_token": bearer,
                "account_signing_key": reply.account_signing_key,
            },
        });
        if let Some(collected) = collected {
            journal["pending_enrollment_id"] = json!(collected);
        }
        let journal_path = enrollment_transition_path(&dir.credential());
        atomic_replace(&journal_path, &serde_json::to_vec(&journal).unwrap()).unwrap();

        let source = dir.secrets();
        let client = super::super::enrollment::client(source.clone(), &path);
        if collected == Some(ID) {
            let outcome = test_runtime().block_on(client.poll(None, 0)).unwrap();
            assert!(
                matches!(
                    outcome,
                    Some(cortexkit_fed_client::enrollment::EnrollmentOutcome::Active { .. })
                ),
                "a poll that recovered the pending install must report it as active"
            );
        } else {
            test_runtime().block_on(client.recover()).unwrap();
        }
        assert_eq!(source.token().unwrap(), bearer);
        assert!(!journal_path.exists());
        assert_eq!(
            rdv_pending::waiting_for_approval(&source, &device).unwrap(),
            collected != Some(ID),
            "only a matching journal can release the pending gate"
        );
    }
}

fn signature_check(
    device: &DeviceKeypair,
    transcript: &str,
    field: &'static str,
) -> impl FnOnce(&Request) + Send + 'static {
    signature_check_for(device, transcript, field, CHALLENGE)
}

fn signature_check_for(
    device: &DeviceKeypair,
    transcript: &str,
    field: &'static str,
    challenge_id: &'static str,
) -> impl FnOnce(&Request) + Send + 'static {
    let key: [u8; 32] = hex::decode(device.require_cloud_signing_key().unwrap().public_key_hex())
        .unwrap()
        .try_into()
        .unwrap();
    let transcript = transcript.to_string();
    move |r| {
        assert_eq!(r.body["challenge_id"], challenge_id);
        let sig =
            Signature::from_slice(&hex::decode(r.body[field].as_str().unwrap()).unwrap()).unwrap();
        VerifyingKey::from_bytes(&key)
            .unwrap()
            .verify_strict(transcript.as_bytes(), &sig)
            .expect("fresh proof must verify over the exact frozen pipe bytes");
        assert_eq!(r.body.as_object().unwrap().len(), 2);
    }
}

#[test]
fn pending_then_active_collects_with_verified_signature_and_installs_before_token_delete() {
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let key = dir.0.join("device.key");
    device.save(&key).unwrap();
    let seal = PushSealKeypair::generate();
    seal.save(&enrollment_key_path(&key, &seal.public().to_hex()))
        .unwrap();
    let initial = view(&device, "pending");
    let ready = view(&device, "active");
    let c = p_challenge(&ready, "collect");
    let server =
        Server::new(vec![
            Step::get(&path(""), status(&initial)),
            Step::get(&path(""), status(&ready)),
            Step::post(&path("/proof/challenge"), &c)
                .check(|r| assert_eq!(r.body, json!({"purpose":"collect"}))),
            Step::post(&path("/collect"), EnrollmentSuccess::Active(active()))
                .check(signature_check(&device, &c.transcript, "ed25519_sig_hex")),
        ]);
    let mut pending = pending(&server, &device);
    pending.push_seal_pubkey_hex = Some(seal.public().to_hex());
    rdv_pending::save(&dir.credential(), &pending).unwrap();
    let mut sleeps = Vec::new();
    wait_with(
        &dir.credential(),
        &device,
        pending,
        0,
        |d| sleeps.push(d),
        |a, p| {
            assert!(
                rdv_pending::pending_path(&dir.credential()).exists(),
                "token must remain until credential installation succeeds"
            );
            install_fixture(
                dir.secrets(),
                &key,
                a.into_credential_response(),
                p.push_seal_pubkey_hex.as_deref().unwrap(),
            )
        },
    )
    .unwrap();
    assert_eq!(
        dir.secrets().credential().unwrap().device_token,
        enrollment_token(ACCOUNT, "installed")
    );
    assert!(!rdv_pending::pending_path(&dir.credential()).exists());
    assert!(sleeps.iter().all(|d| (48..=72).contains(&d.as_secs())));
    assert_eq!(server.finish(), 4);
}

#[test]
fn collect_preserves_typed_pin_mismatch_and_pending_token() {
    let dir = Dir::new();
    let (device, key, public) = install_keys(&dir);
    let ready = view(&device, "active");
    let challenge = p_challenge(&ready, "collect");
    let server = Server::new(vec![
        Step::get(&path(""), status(&ready)),
        Step::post(&path("/proof/challenge"), &challenge),
        Step::post(&path("/collect"), EnrollmentSuccess::Active(active())),
    ]);
    let mut pending = pending(&server, &device);
    pending.enrollment = ready;
    pending.push_seal_pubkey_hex = Some(public);
    rdv_pending::save(&dir.credential(), &pending).unwrap();
    write_enrollment_credential(
        &dir,
        ACCOUNT,
        AccountSigningKeyPair::from_seed("old-pin", [8; 32]).pin(),
    );
    fs::write(
        enrollment_transition_path(&dir.credential()),
        b"unchanged journal",
    )
    .unwrap();
    let before = install_file_bytes(&dir);
    let mut sleeps = 0;
    let error = wait_with(
        &dir.credential(),
        &device,
        pending,
        0,
        |_| {
            sleeps += 1;
            assert_eq!(sleeps, 1, "a pin mismatch must not retry");
        },
        |active, pending| {
            install_fixture(
                dir.secrets(),
                &key,
                active.into_credential_response(),
                pending.push_seal_pubkey_hex.as_deref().unwrap(),
            )
        },
    )
    .unwrap_err();
    assert_eq!(error.kind, CliErrorKind::AccountKeyMismatch);
    assert_eq!(
        install_file_bytes(&dir),
        before,
        "the pending token, credential and journal must remain unchanged"
    );
    assert_eq!(server.finish(), 3);
}

#[test]
fn cancelled_enrollment_is_terminal_and_deletes_token() {
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let server = Server::new(vec![
        Step::get(&path(""), status(&view(&device, "pending"))),
        Step::get(&path(""), status(&view(&device, "cancelled"))),
    ]);
    let pending = pending(&server, &device);
    rdv_pending::save(&dir.credential(), &pending).unwrap();
    let mut sleeps = 0;
    let error = wait_with(
        &dir.credential(),
        &device,
        pending,
        0,
        |_| {
            sleeps += 1;
            assert!(sleeps <= 2, "cancelled status must terminate");
        },
        |_, _| panic!("cancelled enrollment cannot install"),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("enrollment cancelled"),
        "cancelled status must terminate"
    );
    assert!(!rdv_pending::pending_path(&dir.credential()).exists());
    assert!(!dir.credential().exists());
    assert_eq!(server.finish(), 2);
}

#[test]
fn failed_install_retains_owner_only_token_for_resume() {
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let ready = view(&device, "active");
    let c = p_challenge(&ready, "collect");
    let server = Server::new(vec![
        Step::get(&path(""), status(&ready)),
        Step::post(&path("/proof/challenge"), &c),
        Step::post(&path("/collect"), EnrollmentSuccess::Active(active())),
    ]);
    let pending = pending(&server, &device);
    rdv_pending::save(&dir.credential(), &pending).unwrap();
    wait_with(
        &dir.credential(),
        &device,
        pending,
        0,
        |_| {},
        |_, _| Err(cli_error("simulated write failure")),
    )
    .unwrap_err();
    let saved = rdv_pending::load(&dir.credential())
        .unwrap()
        .expect("failed installation must retain enrollment token");
    assert_eq!(saved.enrollment_token, "enrollment-secret");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(rdv_pending::pending_path(&dir.credential()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert_eq!(server.finish(), 3);
}

#[test]
fn expired_enrollment_token_refreshes_with_p_and_persists_new_bearer() {
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let v = view(&device, "pending");
    let c = p_challenge(&v, "refresh");
    let server = Server::new(vec![
        Step::get(&path(""), Value::Null).refusal(401, "auth_failed"),
        Step::post(&path("/proof/challenge"), &c)
            .check(|r| assert_eq!(r.body, json!({"purpose":"refresh"}))),
        Step::post(
            &path("/refresh"),
            json!({"enrollment_token":"refreshed-secret","expires_at_ms":"2000000000000"}),
        )
        .check(signature_check(&device, &c.transcript, "ed25519_sig_hex")),
        Step::get(&path(""), status(&v)).bearer(Some("refreshed-secret")),
        Step::get(&path(""), Value::Null)
            .bearer(Some("refreshed-secret"))
            .refusal(403, "account_not_active"),
    ]);
    let pending = pending(&server, &device);
    rdv_pending::save(&dir.credential(), &pending).unwrap();
    let mut ticks = 0;
    let error = wait_with(
        &dir.credential(),
        &device,
        pending,
        0,
        |_| {
            ticks += 1;
            if ticks == 2 {
                assert_eq!(
                    rdv_pending::load(&dir.credential())
                        .unwrap()
                        .unwrap()
                        .enrollment_token,
                    "refreshed-secret"
                );
            }
        },
        |_, _| panic!(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("account_not_active"));
    assert!(!rdv_pending::pending_path(&dir.credential()).exists());
    assert_eq!(server.finish(), 5);
}

#[test]
fn offline_approval_refreshes_at_current_version_then_collects() {
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let mut approved = view(&device, "active");
    approved.state_version = "2".into();
    let r = p_challenge(&approved, "refresh");
    let c = p_challenge(&approved, "collect");
    let server = Server::new(vec![
        Step::get(&path(""), Value::Null).refusal(401, "auth_failed"),
        Step::post(&path("/proof/challenge"), &r),
        Step::post(
            &path("/refresh"),
            json!({"enrollment_token":"refreshed-secret","expires_at_ms":"2000000000000"}),
        )
        .check(signature_check(&device, &r.transcript, "ed25519_sig_hex")),
        Step::get(&path(""), status(&approved)).bearer(Some("refreshed-secret")),
        Step::post(&path("/proof/challenge"), &c).bearer(Some("refreshed-secret")),
        Step::post(&path("/collect"), EnrollmentSuccess::Active(active()))
            .bearer(Some("refreshed-secret"))
            .check(signature_check(&device, &c.transcript, "ed25519_sig_hex")),
    ]);
    let old = pending(&server, &device);
    assert_eq!(old.enrollment.state_version, "1");
    rdv_pending::save(&dir.credential(), &old).unwrap();
    let resumed = rdv_pending::load(&dir.credential()).unwrap().unwrap();
    let mut installed = false;
    wait_with(
        &dir.credential(),
        &device,
        resumed,
        0,
        |_| {},
        |_, p| {
            assert_eq!(p.enrollment.state_version, "2");
            installed = true;
            Ok(())
        },
    )
    .unwrap();
    assert!(installed);
    assert!(!rdv_pending::pending_path(&dir.credential()).exists());
    assert_eq!(server.finish(), 6);
}

#[test]
fn enrollment_union_preserves_active_and_pending_and_retry_after() {
    let device = DeviceKeypair::generate().unwrap();
    let v = view(&device, "pending");
    let server = Server::new(vec![Step::post("/v1/device/enroll", json!({"status":"pending","enrollment":v,"enrollment_token":"enrollment-secret","retry_after_s":60})).bearer(Some("human-secret")).retry(90),
        Step::post("/v1/device/enroll", EnrollmentSuccess::Active(active())).bearer(Some("human-secret"))]);
    let runtime = test_runtime();
    let req = EnrollRequest {
        challenge_id: CHALLENGE.into(),
        ed25519_sig_hex: "11".repeat(64),
        x25519_proof_hex: "22".repeat(32),
        rotation_sig_hex: None,
    };
    let (reply, retry) = runtime
        .block_on(test_probes::enroll(&server.url, "human-secret", &req))
        .unwrap();
    assert!(matches!(reply, EnrollmentSuccess::Pending { .. }));
    assert_eq!(retry, 90);
    let (reply, _) = runtime
        .block_on(test_probes::enroll(&server.url, "human-secret", &req))
        .unwrap();
    assert!(matches!(reply, EnrollmentSuccess::Active(_)));
    assert_eq!(server.finish(), 2);
}

fn a_challenge(v: &EnrollmentView, actor: &DeviceKeypair, action: &str) -> ActionChallenge {
    let actor = actor.public().to_hex();
    let tag = if action == "approve" {
        "approval"
    } else {
        "cancel"
    };
    ActionChallenge { challenge_id: CHALLENGE.into(), nonce: NONCE.into(), expires_at_ms: "2000000000000".into(), account: v.account.clone(), lifecycle_generation: "0".into(),
        enrollment_id: v.enrollment_id.clone(), enrollment_version: v.state_version.clone(), action: action.into(), target_roster: v.roster.clone(), target_device_id: v.device_id.clone(), target_approval_fingerprint: v.fingerprint.clone(),
        ed25519_pubkey_hex: v.ed25519_pubkey_hex.clone(), x25519_pubkey_hex: v.x25519_pubkey_hex.clone(), approver_roster: "rendezvous".into(), approver_device_id: actor.clone(), approver_generation: "1".into(), actor_key_id: "-".into(), predecessor: None, machine: v.machine.clone(),
        transcript: format!("ck-device-{tag}-v1|account.cortexkit.io|{}|0|{}|{}|{}|{}|{}|-|-|-|rendezvous|{actor}|1|-|{CHALLENGE}|{NONCE}|2000000000000", v.account, v.roster, v.enrollment_id, v.state_version, v.device_id, v.fingerprint) }
}

#[test]
fn approve_and_cancel_send_verified_a_proofs() {
    for action in ["approve", "cancel"] {
        let actor = DeviceKeypair::generate().unwrap();
        let target = DeviceKeypair::generate().unwrap();
        let v = view(&target, "pending");
        let c = a_challenge(&v, &actor, action);
        let decided = view(
            &target,
            if action == "approve" {
                "active"
            } else {
                "cancelled"
            },
        );
        let server = Server::new(vec![Step::post(&format!("/v1/device/approvals/{ID}/challenge"), &c).bearer(Some("device-secret")).check({ let v = v.clone(); let action = action.to_string(); move |r| {
            assert_eq!(r.body, json!({"action":action,"target_roster":"rendezvous","target_approval_fingerprint":v.fingerprint,"enrollment_version":"1"}));
        }}), Step::post(&format!("/v1/device/approvals/{ID}/{action}"), json!({"enrollment":decided})).bearer(Some("device-secret")).check(signature_check(&actor, &c.transcript, "signature"))]);
        let http = Http::new(&server.url).unwrap();
        let code = v.validate().unwrap();
        let result = enrollment_action(
            &http,
            "device-secret",
            &actor,
            &v,
            action,
            Cursor::new(format!("{code}\n")),
        )
        .unwrap();
        assert_eq!(
            result.state,
            if action == "approve" {
                "active"
            } else {
                "cancelled"
            }
        );
        assert_eq!(server.finish(), 2);
    }
}

/// A pending card that replaces another rendezvous device. Its predecessor is the
/// closed three-member object, and the A proof retires exactly that id.
fn replacement(v: &mut EnrollmentView) {
    v.predecessor = Some(PredecessorView {
        device_id: "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f".into(),
        approval_generation: "3".into(),
        approval_fingerprint: "1967a299914b432a3ae59d1b7184cf63ce149f20de4cdc9a7de619065a155d84"
            .into(),
    });
}

fn replacement_a_challenge(
    v: &EnrollmentView,
    actor: &DeviceKeypair,
    action: &str,
) -> ActionChallenge {
    let mut c = a_challenge(v, actor, action);
    let tag = if action == "approve" {
        "approval"
    } else {
        "cancel"
    };
    let p = v.predecessor.as_ref().unwrap();
    c.predecessor = v.predecessor.clone();
    c.transcript = format!(
        "ck-device-{tag}-v1|account.cortexkit.io|{}|0|{}|{}|{}|{}|{}|{}|{}|{}|rendezvous|{}|1|-|{CHALLENGE}|{NONCE}|2000000000000",
        v.account, v.roster, v.enrollment_id, v.state_version, v.device_id, v.fingerprint,
        p.device_id, p.approval_generation, p.approval_fingerprint, c.approver_device_id
    );
    c
}

#[test]
fn replacement_card_shows_the_predecessor_and_signs_a_proof_for_it() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let mut v = view(&target, "pending");
    replacement(&mut v);
    let c = replacement_a_challenge(&v, &actor, "approve");
    assert_eq!(
        c.build(&v, "approve", &actor.public().to_hex())
            .unwrap()
            .as_str(),
        c.transcript
    );
    let decided = view(&target, "active");
    let server = Server::new(vec![
        Step::post(&format!("/v1/device/approvals/{ID}/challenge"), &c)
            .bearer(Some("device-secret")),
        Step::post(
            &format!("/v1/device/approvals/{ID}/approve"),
            json!({"enrollment":decided}),
        )
        .bearer(Some("device-secret"))
        .check(signature_check(&actor, &c.transcript, "signature")),
    ]);
    let http = Http::new(&server.url).unwrap();
    let code = v.validate().unwrap();
    let result = enrollment_action(
        &http,
        "device-secret",
        &actor,
        &v,
        "approve",
        Cursor::new(format!("{code}\n")),
    )
    .unwrap();
    assert_eq!(result.state, "active");
    assert_eq!(server.finish(), 2);

    // A challenge that retires a different predecessor than the card shows is
    // refused before anything is signed or sent.
    let mut other = c.clone();
    other.predecessor.as_mut().unwrap().approval_generation = "4".into();
    assert!(other
        .build(&v, "approve", &actor.public().to_hex())
        .is_err());
}

/// The service adds a text for people to `revoked` and `auth_failed`. It must not
/// hide which refusal it is: the person would read "retry later" for a token
/// that the service no longer accepts.
#[test]
fn a_text_beside_a_refusal_keeps_its_code() {
    let mut step = Step::get("/v1/device/approvals", json!({})).refusal(401, "revoked");
    step.body["message"] = json!("this token was replaced");
    let server = Server::new(vec![step]);
    let reply = Http::new(&server.url).unwrap().request::<Value>(
        "v1/device/approvals",
        Some("enrollment-secret"),
        None,
    );
    assert!(
        matches!(reply, Err(Failure::Refusal { ref code, status: 401, .. }) if code == "revoked")
    );
    assert_eq!(server.finish(), 1);
}

/// A proxy in front of the service answers with a page of its own when the service is away.
/// That is no refusal, and trying again helps.
#[test]
fn a_page_instead_of_a_server_fault_counts_like_no_answer() {
    for (status, transport) in [(502, true), (429, true), (404, false)] {
        let mut step = Step::get("/v1/device/approvals", json!("not an error object"));
        step.status = status;
        let server = Server::new(vec![step]);
        let reply = Http::new(&server.url).unwrap().request::<Value>(
            "v1/device/approvals",
            Some("enrollment-secret"),
            None,
        );
        assert_eq!(
            matches!(reply, Err(Failure::Transport)),
            transport,
            "HTTP {status}"
        );
        assert_eq!(server.finish(), 1);
    }
}

#[test]
fn mistyped_code_refuses_without_any_http_request() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let v = view(&target, "pending");
    let correct = v.validate().unwrap().replace('-', "");
    let wrong = if correct == "000000000000" {
        "111111111111"
    } else {
        "000000000000"
    };
    let server = Server::new(vec![]);
    let http = Http::new(&server.url).unwrap();
    let error = enrollment_action(
        &http,
        "device-secret",
        &actor,
        &v,
        "approve",
        Cursor::new(format!("{wrong}\n")),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("code comparison refused"),
        "mistyped code must refuse before challenge or signature"
    );
    assert_eq!(server.finish(), 0);
}

#[test]
fn bare_yes_cannot_approve() {
    assert!(retype("1234-5678-9012", Cursor::new("y\n")).is_err());
    assert!(retype("1234-5678-9012", Cursor::new("yes\n")).is_err());
    assert!(retype("1234-5678-9012", Cursor::new("123456789012\n")).is_ok());
}

#[test]
fn changed_challenge_version_refuses_before_signing() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let v = view(&target, "pending");
    let mut changed = v.clone();
    changed.state_version = "2".into();
    let c = a_challenge(&changed, &actor, "approve");
    let server = Server::new(vec![Step::post(
        &format!("/v1/device/approvals/{ID}/challenge"),
        c,
    )
    .bearer(Some("device-secret"))]);
    let http = Http::new(&server.url).unwrap();
    let error = enrollment_action(
        &http,
        "device-secret",
        &actor,
        &v,
        "approve",
        Cursor::new(v.validate().unwrap()),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("context does not match"),
        "changed challenge version must refuse before signing"
    );
    assert_eq!(server.finish(), 1);
}

#[test]
fn changed_challenge_identity_fields_and_transcript_are_rejected() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let v = view(&target, "pending");
    let original = a_challenge(&v, &actor, "approve");
    let fields = [
        "account",
        "enrollment_id",
        "enrollment_version",
        "target_roster",
        "target_device_id",
        "target_approval_fingerprint",
        "ed25519_pubkey_hex",
        "x25519_pubkey_hex",
        "approver_roster",
        "approver_device_id",
        "actor_key_id",
        "action",
        "transcript",
    ];
    for field in fields {
        let mut raw = serde_json::to_value(&original).unwrap();
        raw[field] = json!("substituted");
        let changed: ActionChallenge = serde_json::from_value(raw).unwrap();
        assert!(
            changed
                .build(&v, "approve", &actor.public().to_hex())
                .is_err(),
            "{field}"
        );
    }
    let original = p_challenge(&v, "collect");
    for field in [
        "purpose",
        "account",
        "enrollment_id",
        "enrollment_version",
        "target_roster",
        "target_device_id",
        "target_approval_fingerprint",
        "ed25519_pubkey_hex",
        "x25519_pubkey_hex",
        "transcript",
    ] {
        let mut raw = serde_json::to_value(&original).unwrap();
        raw[field] = json!("substituted");
        let changed: PossessionChallenge = serde_json::from_value(raw).unwrap();
        assert!(changed.build(&v, "collect").is_err(), "{field}");
    }
}

#[test]
fn stale_challenge_is_refetched_only_once() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let v = view(&target, "pending");
    let c = a_challenge(&v, &actor, "approve");
    let mut steps = Vec::new();
    for _ in 0..2 {
        steps.push(
            Step::post(&format!("/v1/device/approvals/{ID}/challenge"), &c)
                .bearer(Some("device-secret")),
        );
        steps.push(
            Step::post(&format!("/v1/device/approvals/{ID}/approve"), Value::Null)
                .bearer(Some("device-secret"))
                .refusal(409, "challenge_expired")
                .check(signature_check(&actor, &c.transcript, "signature")),
        );
    }
    let server = Server::new(steps);
    let http = Http::new(&server.url).unwrap();
    let error = enrollment_action(
        &http,
        "device-secret",
        &actor,
        &v,
        "approve",
        Cursor::new(v.validate().unwrap()),
    )
    .unwrap_err();
    assert!(error.to_string().contains("challenge_expired"));
    assert_eq!(server.finish(), 4);
}

/// The connection can die after the service took the decision. The person has said
/// yes once, so the same signature goes out once more over a new connection.
#[test]
fn a_signed_answer_without_a_reply_is_sent_once_more() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let v = view(&target, "pending");
    let c = a_challenge(&v, &actor, "approve");
    let ask = || {
        Step::post(&format!("/v1/device/approvals/{ID}/challenge"), &c)
            .bearer(Some("device-secret"))
    };
    let approve = || {
        Step::post(
            &format!("/v1/device/approvals/{ID}/approve"),
            json!({"enrollment":view(&target,"active")}),
        )
        .bearer(Some("device-secret"))
        .check(signature_check(&actor, &c.transcript, "signature"))
    };
    let lost = || {
        let mut step = approve();
        step.disconnect = true;
        step
    };
    let refused = |status, code| approve().refusal(status, code);
    for (what, steps, expected) in [
        (
            "the repeat is answered",
            vec![ask(), lost(), approve()],
            Ok(()),
        ),
        (
            "a refusal that doesn't come from the decision",
            vec![ask(), refused(503, "approval_unavailable"), approve()],
            Ok(()),
        ),
        (
            "the first request never arrived, and the challenge is too old",
            vec![
                ask(),
                lost(),
                refused(409, "challenge_expired"),
                ask(),
                approve(),
            ],
            Ok(()),
        ),
        (
            "nothing says whether the decision counted",
            vec![ask(), lost(), refused(401, "revoked")],
            Err("It may have counted"),
        ),
        (
            "neither does a refusal that can also follow the decision",
            vec![
                ask(),
                refused(503, "approval_unavailable"),
                refused(503, "approval_unavailable"),
            ],
            Err("It may have counted"),
        ),
        (
            "nor one that has nothing to do with it",
            vec![
                ask(),
                refused(503, "approval_unavailable"),
                refused(401, "revoked"),
            ],
            Err("It may have counted"),
        ),
        (
            "there is no third time",
            vec![ask(), lost(), lost()],
            Err("It may have counted"),
        ),
        (
            "a full account is an answer",
            vec![ask(), refused(503, "activation_pending")],
            Err("activation_pending"),
        ),
    ] {
        let requests = steps.len();
        let server = Server::new(steps);
        let result = submit_enrollment_action(
            &Http::new(&server.url).unwrap(),
            "device-secret",
            &actor,
            &v,
            "approve",
        );
        match (&result, expected) {
            (Ok(view), Ok(())) => assert_eq!(view.state, "active", "{what}"),
            (Err(error), Err(text)) => {
                assert!(error.to_string().contains(text), "{what}: {error}")
            }
            _ => panic!("{what}: {result:?}"),
        }
        assert_eq!(server.finish(), requests, "{what}");
    }
}

/// "It may have counted" is said only if a signed request can have arrived.
#[test]
fn a_decision_that_never_went_out_isnt_called_unconfirmed() {
    let refusal = |status, code: &str| Failure::Refusal {
        code: code.into(),
        status,
        retry: 0,
    };
    for (first, second, unconfirmed) in [
        (Failure::Unsent, Failure::Unsent, false),
        (Failure::Unsent, refusal(401, "revoked"), false),
        (Failure::Unsent, Failure::Transport, true),
        (Failure::Unsent, refusal(503, "approval_unavailable"), true),
        (Failure::Transport, Failure::Unsent, true),
        (Failure::Transport, refusal(401, "revoked"), true),
        (Failure::Transport, refusal(409, "challenge_expired"), false),
    ] {
        let what = format!("{first:?}, then {second:?}");
        let end = after_repeat(&first, second, false);
        assert_eq!(matches!(end, Failure::Unconfirmed), unconfirmed, "{what}");
    }

    // The service is gone when the signed request should go out.
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let v = view(&target, "pending");
    let challenge = serde_json::to_string(&a_challenge(&v, &actor, "approve")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let service = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        // Before the answer, so that the next connection finds nobody.
        drop(listener);
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        reader.read_exact(&mut vec![0; length]).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{challenge}",
            challenge.len()
        )
        .unwrap();
    });
    let result = submit_enrollment_action(
        &Http::new(&url).unwrap(),
        "device-secret",
        &actor,
        &v,
        "approve",
    );
    service.join().unwrap();
    assert!(matches!(result, Err(Failure::Unsent)), "{result:?}");
}

/// `removal_conflict` says that the removal is stored. The person must not read
/// that it was refused, or believe that a lost device still has access.
#[test]
fn a_stored_removal_isnt_called_refused() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let v = removal(&target, "pending");
    let c = d_challenge(&v, &actor, "authorize");
    // The first answer says that it is stored, so no later one can deny it.
    for second in ["removal_conflict", "removal_already_decided"] {
        let decide = |code| {
            Step::post(&format!("/v1/device/removals/{ID}/authorize"), Value::Null)
                .bearer(Some("device-secret"))
                .refusal(409, code)
        };
        let server = Server::new(vec![
            Step::post(&format!("/v1/device/removals/{ID}/challenge"), &c)
                .bearer(Some("device-secret")),
            decide("removal_conflict"),
            decide(second),
        ]);
        let result = submit_removal_action(
            &Http::new(&server.url).unwrap(),
            "device-secret",
            &actor,
            &v,
            "authorize",
        );
        assert!(
            matches!(result, Err(Failure::Unconfirmed)),
            "{second}: {result:?}"
        );
        assert_eq!(server.finish(), 3);
    }
}

/// The service forgets its answer to a computer's removal of itself when the
/// challenge expires, so `challenge_expired` after a lost answer proves nothing.
#[test]
fn a_repeated_removal_of_this_computer_isnt_called_refused() {
    let device = DeviceKeypair::generate().unwrap();
    let v = removal(&device, "pending");
    let c = d_challenge(&v, &device, "authorize");
    let remove = || {
        Step::post("/v1/device/removals/self", Value::Null)
            .bearer(None)
            .check(signature_check(&device, &c.transcript, "signature"))
    };
    let mut lost = remove();
    lost.disconnect = true;
    let server = Server::new(vec![
        Step::post("/v1/device/removals/self/challenge", &c).bearer(None),
        lost,
        remove().refusal(409, "challenge_expired"),
    ]);
    let result = self_revoke(
        &Http::new(&server.url).unwrap(),
        &device,
        ACCOUNT,
        &confirmed_removal_target(&v),
        false,
        || Ok(()),
    );
    assert!(matches!(result, Err(Failure::Unconfirmed)), "{result:?}");
    assert_eq!(server.finish(), 3);
}

#[test]
fn server_not_the_computer_clock_decides_challenge_expiry() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let v = view(&target, "pending");
    let mut c = a_challenge(&v, &actor, "approve");
    c.expires_at_ms = "1".into();
    c.transcript = c.transcript.replace("2000000000000", "1");
    let server = Server::new(vec![
        Step::post(&format!("/v1/device/approvals/{ID}/challenge"), &c)
            .bearer(Some("device-secret")),
        Step::post(
            &format!("/v1/device/approvals/{ID}/approve"),
            json!({"enrollment":view(&target,"active")}),
        )
        .bearer(Some("device-secret"))
        .check(signature_check(&actor, &c.transcript, "signature")),
    ]);
    let result = enrollment_action(
        &Http::new(&server.url).unwrap(),
        "device-secret",
        &actor,
        &v,
        "approve",
        Cursor::new(v.validate().unwrap()),
    )
    .unwrap();
    assert_eq!(result.state, "active");
    assert_eq!(server.finish(), 2);
}

#[test]
fn withdraw_uses_verified_owner_p_proof_and_deletes_token() {
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let key = dir.0.join("device.key");
    device.save(&key).unwrap();
    let v = view(&device, "pending");
    let c = p_challenge(&v, "withdraw");
    let server = Server::new(vec![
        Step::get(&path(""), status(&v)),
        Step::post(&path("/proof/challenge"), &c)
            .check(|r| assert_eq!(r.body, json!({"purpose":"withdraw"}))),
        Step::post(
            &path("/cancel"),
            json!({"enrollment":view(&device, "cancelled")}),
        )
        .check(signature_check(&device, &c.transcript, "ed25519_sig_hex")),
    ]);
    let source = dir.source_with(Arc::new(DeviceKeypair::load(&key).unwrap()));
    let staged = fed_core::identity::PushSealKeypair::generate();
    source.save_push_key(&key, &staged, false).unwrap();
    let mut pending = pending(&server, &device);
    pending.push_seal_pubkey_hex = Some(staged.public().to_hex());
    rdv_pending::save(&dir.credential(), &pending).unwrap();
    let staged_path = enrollment_key_path(&key, &staged.public().to_hex());
    assert!(staged_path.exists());
    let context = crate::secret_ops::Context::new(
        source.clone(),
        key,
        &server.url,
        true,
        dir.0.join("store.db"),
        Arc::new(crate::rdv_renew::production(source, &server.url)),
    )
    .unwrap();
    test_runtime().block_on(daemon_withdraw(&context)).unwrap();
    assert!(!rdv_pending::pending_path(&dir.credential()).exists());
    assert!(!staged_path.exists());
    assert!(!dir.credential().exists());
    assert_eq!(server.finish(), 3);
}

#[test]
fn enrollment_recovers_the_kept_name_only_as_a_default_on_both_paths() {
    use crate::{
        pair_join,
        secret_ops::{Context, EnrollParams},
        secret_source::SecretSource,
    };
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use subc_client_rs::HandlerOutcome;

    const TOKEN: &str = "e30.eyJzdWIiOiJhY2NvdW50In0.fixture";
    let dir = Dir::new();
    let open = |path: &Path, device: &DeviceKeypair| {
        let store = Arc::new(
            crate::store::FedStore::open(&StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: path.to_str().unwrap().into(),
                },
            })
            .unwrap(),
        );
        store
            .record_public_key(device.public(), device.cloud_signing_public_hex())
            .unwrap();
        store
    };
    let previous = DeviceKeypair::generate().unwrap();
    let kept = dir.0.join("before-2026-04-04");
    fs::create_dir(&kept).unwrap();
    let kept_db = kept.join("store.db");
    drop(open(&kept_db, &previous));
    let kept = rusqlite::Connection::open(&kept_db).unwrap();
    kept.execute(
        "INSERT INTO rdv_own_registry_name VALUES (1, ?1, 'Café', 'prior-account')",
        [previous.public().to_hex()],
    )
    .unwrap();

    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let key = dir.0.join("device.key");
    device.save(&key).unwrap();
    let db = dir.0.join("store.db");
    let store = open(&db, &device);
    let current = rusqlite::Connection::open(&db).unwrap();
    let source = Arc::new(SecretSource::from_keypair(device.clone(), store));
    source.initialize_credential(&dir.credential()).unwrap();
    let host = fed_core::rdv::to_nfc(&crate::cli::default_enroll_device_name().unwrap());
    let runtime = test_runtime();
    let check = |join, explicit: Option<&str>, expected: &str| {
        let expected = expected.to_owned();
        let server = Server::new(vec![Step::post("/v1/device/enroll/challenge", json!({}))
            .bearer(Some(TOKEN))
            .refusal(403, "account_deleted")
            .check(move |req| assert_eq!(req.body["device_name"], expected))]);
        let context = Arc::new(
            Context::new(
                source.clone(),
                key.clone(),
                &server.url,
                true,
                db.clone(),
                Arc::new(crate::rdv_renew::production(source.clone(), &server.url)),
            )
            .unwrap(),
        );
        runtime.block_on(async {
            let _guard = context.writer.lock().await;
            if join {
                let result = pair_join::handle(
                    &context,
                    pair_join::ENROLL,
                    json!({
                        "account_token": TOKEN, "signin_context": "fixture-login",
                    }),
                )
                .await;
                assert!(
                    matches!(result, HandlerOutcome::ErrorWithDetail { detail, .. }
                    if detail["cloud_code"] == "account_deleted")
                );
            } else {
                let error = crate::cli::enrollment::start_or_poll(
                    &context,
                    EnrollParams {
                        account_token: Some(TOKEN.into()),
                        device_name: explicit.map(str::to_owned),
                        ..Default::default()
                    },
                )
                .await
                .unwrap_err();
                assert_eq!(error.to_string(), "the account was deleted");
            }
        });
        assert_eq!(server.finish(), 1);
    };
    check(false, Some("Explicit"), "Explicit");
    for join in [false, true] {
        check(join, None, "Café");
    }
    current
        .execute(
            "INSERT INTO rdv_own_registry_name VALUES (1, ?1, 'Later Rename', 'current-account')",
            [device.public().to_hex()],
        )
        .unwrap();
    for join in [false, true] {
        check(join, None, &host);
    }
    current
        .execute("DELETE FROM rdv_own_registry_name", [])
        .unwrap();
    kept.execute("UPDATE rdv_own_registry_name SET name = 'not|valid'", [])
        .unwrap();
    for join in [false, true] {
        check(join, None, &host);
    }
    kept.execute("DROP TABLE rdv_own_registry_name", [])
        .unwrap();
    for join in [false, true] {
        check(join, None, &host);
    }
}

#[test]
fn the_service_sets_the_wait_and_transport_errors_back_off() {
    assert_eq!(delay(0, 0, 48), Duration::from_secs(48));
    assert_eq!(delay(0, 5, 60), Duration::from_secs(5));
    assert_eq!(delay(0, 90, 48), Duration::from_secs(90));
    assert_eq!(delay(1, 0, 60), Duration::from_secs(10));
    assert_eq!(delay(2, 0, 60), Duration::from_secs(20));
    assert_eq!(delay(6, 0, 60), Duration::from_secs(300));
    assert_eq!(delay(1, 90, 60), Duration::from_secs(90));
    assert_eq!(delay(30, 600, 60), Duration::from_secs(600));
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let mut disconnected = Step::get(&path(""), Value::Null);
    disconnected.disconnect = true;
    let server = Server::new(vec![
        disconnected,
        Step::get(&path(""), Value::Null)
            .refusal(503, "approval_unavailable")
            .retry(420),
        Step::get(&path(""), status(&view(&device, "cancelled"))),
    ]);
    let p = pending(&server, &device);
    rdv_pending::save(&dir.credential(), &p).unwrap();
    let mut sleeps = Vec::new();
    wait_with(
        &dir.credential(),
        &device,
        p,
        100,
        |d| sleeps.push(d),
        |_, _| panic!(),
    )
    .unwrap_err();
    assert_eq!(
        sleeps,
        vec![
            Duration::from_secs(100),
            Duration::from_secs(10),
            Duration::from_secs(420)
        ]
    );
    assert_eq!(server.finish(), 3);
}

#[test]
fn restart_resumes_persisted_enrollment_without_starting_a_new_one() {
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let v = view(&device, "pending");
    let server = Server::new(vec![
        Step::get(&path(""), status(&v)),
        Step::get(&path(""), status(&view(&device, "cancelled"))),
    ]);
    let p = pending(&server, &device);
    rdv_pending::save(&dir.credential(), &p).unwrap();
    let mut sleeps = 0;
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = wait_with(
            &dir.credential(),
            &device,
            p,
            0,
            |_| {
                sleeps += 1;
                assert!(sleeps < 2, "simulated Ctrl-C");
            },
            |_, _| panic!(),
        );
    }));
    assert!(interrupted.is_err());
    assert!(!dir.credential().exists());
    let resumed = rdv_pending::load(&dir.credential()).unwrap().unwrap();
    assert_eq!(resumed.enrollment.enrollment_id, ID);
    let error = wait_with(
        &dir.credential(),
        &device,
        resumed,
        0,
        |_| {},
        |_, _| panic!(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("enrollment cancelled"));
    assert_eq!(server.finish(), 2);
}

fn removal(target: &DeviceKeypair, state: &str) -> RemovalView {
    let v = view(target, "pending");
    RemovalView {
        removal_id: ID.into(),
        account: v.account,
        target_roster: v.roster,
        target_device_id: v.device_id,
        target_approval_generation: "1".into(),
        target_approval_fingerprint: v.fingerprint,
        ed25519_pubkey_hex: v.ed25519_pubkey_hex,
        x25519_pubkey_hex: v.x25519_pubkey_hex,
        kind: "revoke".into(),
        device_name: v.device_name,
        platform: v.platform,
        signin_method: v.signin_method,
        created_at_ms: v.created_at_ms,
        execute_after_ms: v.activate_after_ms,
        state: state.into(),
        state_version: "1".into(),
        automatic_hold: v.automatic_hold,
        owner_fenced: false,
        external_cleanup_pending: false,
    }
}

fn confirmed_removal_target(own: &RemovalView) -> ConfirmedTarget {
    ConfirmedTarget {
        id: own.target_device_id.clone(),
        ed25519: own.ed25519_pubkey_hex.clone(),
        fingerprint: own.target_approval_fingerprint.clone(),
    }
}

#[test]
fn removal_pages_refuse_more_than_fifty_rows() {
    let target = DeviceKeypair::generate().unwrap();
    let rows = |count| {
        (0..count)
            .map(|index| RemovalView {
                removal_id: format!("01ARZ3NDEKTSV4RRFFQ69G{index:04}"),
                ..removal(&target, "pending")
            })
            .collect::<Vec<_>>()
    };
    let server = Server::new(vec![
        Step::get(
            "/v1/device/removals",
            json!({"removals": rows(50), "cursor": null}),
        ),
        Step::get(
            "/v1/device/removals",
            json!({"removals": rows(51), "cursor": null}),
        ),
    ]);
    let http = Http::new(&server.url).unwrap();
    assert_eq!(removal_list(&http, "enrollment-secret").unwrap().len(), 50);
    let result = removal_list(&http, "enrollment-secret");
    assert!(matches!(result, Err(Failure::Invalid(message)) if message.contains("50 rows")));
    assert_eq!(server.finish(), 2);
}

fn d_challenge(v: &RemovalView, actor: &DeviceKeypair, action: &str) -> RemovalChallenge {
    let actor = actor.public().to_hex();
    RemovalChallenge { challenge_id: CHALLENGE.into(), nonce: NONCE.into(), expires_at_ms: "2000000000000".into(), account: v.account.clone(), lifecycle_generation: "0".into(), removal_id: v.removal_id.clone(), removal_version: v.state_version.clone(),
        action: action.into(), kind: v.kind.clone(), target_roster: v.target_roster.clone(), target_device_id: v.target_device_id.clone(), target_approval_generation: v.target_approval_generation.clone(), target_approval_fingerprint: v.target_approval_fingerprint.clone(),
        ed25519_pubkey_hex: v.ed25519_pubkey_hex.clone(), x25519_pubkey_hex: v.x25519_pubkey_hex.clone(), actor_roster: "rendezvous".into(), actor_device_id: actor.clone(), actor_approval_generation: "1".into(), actor_key_id: "-".into(),
        transcript: format!("ck-device-removal-{action}-v1|account.cortexkit.io|{}|0|{}|{}|{}|{}|{}|{}|{}|rendezvous|{actor}|1|-|{CHALLENGE}|{NONCE}|2000000000000", v.account, v.removal_id, v.state_version, v.kind, v.target_roster, v.target_device_id, v.target_approval_generation, v.target_approval_fingerprint) }
}

#[test]
fn other_device_removal_and_rotation_and_cancel_use_verified_d_proofs() {
    for (kind, action) in [
        ("revoke", "authorize"),
        ("rotate-token", "authorize"),
        ("revoke", "cancel"),
    ] {
        let actor = DeviceKeypair::generate().unwrap();
        let target = DeviceKeypair::generate().unwrap();
        let mut v = removal(&target, "pending");
        v.kind = kind.into();
        let c = d_challenge(&v, &actor, action);
        let mut decided = v.clone();
        decided.state = if action == "cancel" {
            "cancelled"
        } else {
            "retiring"
        }
        .into();
        let server = Server::new(vec![Step::post(&format!("/v1/device/removals/{ID}/challenge"), &c).bearer(Some("device-secret")).check({ let v = v.clone(); let action = action.to_string(); move |r| assert_eq!(r.body, json!({"action":action,"removal_version":"1","target_approval_fingerprint":v.target_approval_fingerprint})) }),
            Step::post(&format!("/v1/device/removals/{ID}/{action}"), json!({"removal":decided})).bearer(Some("device-secret")).check(signature_check(&actor, &c.transcript, "signature"))]);
        let http = Http::new(&server.url).unwrap();
        let result = removal_action(
            &http,
            "device-secret",
            &actor,
            &v,
            action,
            Cursor::new(v.validate().unwrap()),
        )
        .unwrap();
        assert_eq!(result.kind, kind);
        assert_eq!(server.finish(), 2);
    }
}

#[test]
fn legacy_removal_cancel_checks_code_confirmation_and_the_current_sign_in() {
    use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
    use subc_protocol::Principal;

    let owner = crate::rdv_renew::tests::Harness::new(30 * 86_400_000);
    let token: &'static str = Box::leak(owner.original.device_token.clone().into_boxed_str());
    let renewed: &'static str = Box::leak(
        crate::rdv_renew::tests::token(&owner.keypair, 1_900_000_000_000).into_boxed_str(),
    );
    let target = DeviceKeypair::generate().unwrap();
    let mut pending = removal(&target, "pending");
    pending.device_name = "lap\u{200b}top".into();
    pending.platform = "macos".into();
    let code = pending.validate().unwrap();
    let challenge = d_challenge(&pending, &owner.keypair, "cancel");
    let mut decided = pending.clone();
    decided.state = "cancelled".into();
    let list = |bearer| {
        Step::get(
            "/v1/device/removals",
            json!({"removals":[&pending],"cursor":null}),
        )
        .bearer(Some(bearer))
    };
    let server = Server::new(vec![
        list(token),
        list(token),
        list(token),
        Step::post(&format!("/v1/device/removals/{ID}/challenge"), &challenge)
            .bearer(Some(renewed)),
        Step::post(
            &format!("/v1/device/removals/{ID}/cancel"),
            json!({"removal":decided}),
        )
        .bearer(Some(renewed))
        .check(signature_check(
            &owner.keypair,
            &challenge.transcript,
            "signature",
        )),
        list(renewed),
    ]);
    let context = Arc::new(
        crate::secret_ops::Context::new(
            owner.secrets.clone(),
            owner.path.with_extension("identity"),
            &server.url,
            true,
            owner.path.with_extension("store"),
            owner.renewal.clone(),
        )
        .unwrap(),
    );
    test_runtime().block_on(async {
        for (typed, verdict, expected_error) in [
            ("000000000000", Ok(()), Some("fed_bad_request")),
            (
                code.as_str(),
                Err(OperatorConfirmError::Declined),
                Some("fed_operator_confirmation_refused"),
            ),
            (code.as_str(), Ok(()), None),
        ] {
            let request = json!({"params":{"removal_id":ID,"code":typed}});
            let result = crate::secret_ops::cancel_removal(
                Some(context.clone()),
                Some(&Principal::Direct),
                &request,
                |summary| {
                    assert_ne!(typed, "000000000000", "wrong code must not prompt");
                    assert_eq!(
                        summary.english(),
                        "Keep \"laptop\" (macOS) in your account? Somebody asked to remove it."
                    );
                    if verdict.is_ok() {
                        assert!(owner.secrets.renew_token(token, renewed.into()).unwrap());
                    }
                    std::future::ready(verdict)
                },
                std::future::pending(),
            )
            .await;
            match (result, expected_error) {
                (
                    HandlerOutcome::Error { code, .. }
                    | HandlerOutcome::ErrorWithDetail { code, .. },
                    Some(expected),
                ) => assert_eq!(code, expected),
                (HandlerOutcome::Response(body), None) => {
                    let reply: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(reply["removal_id"], ID);
                    assert_eq!(reply["state"], "cancelled");
                }
                (other, expected) => panic!("expected {expected:?}; got {other:?}"),
            }
        }
        let request = json!({"params":{"removal_id":ID,"code":code}});
        let result = crate::secret_ops::cancel_removal(Some(context.clone()), Some(&Principal::Direct), &request,
            |_| async {
                use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
                let mut claims: Value = crate::rdv_renew::decode_token_claims(renewed).unwrap();
                claims["account_id"] = json!("01ARZ3NDEKTSV4RRFFQ69G5FAW");
                let new_token = format!("{}.seal", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()));
                let request = json!({"params":{"device_token":new_token,"account_signing_key":owner.original.account_signing_key}});
                let result = crate::secret_ops::handle(Some(context.clone()), crate::secret_ops::LOGIN, Some(&Principal::Direct), request).await;
                assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
                Ok(())
            }, std::future::pending()).await;
        assert!(matches!(result, HandlerOutcome::Error { ref code, ref message }
            if code == "fed_operation_failed" && message == "The account changed. Refresh devices list and try again."), "{result:?}");
    });
    assert_eq!(server.finish(), 6);
}

#[test]
fn self_challenge_replays_the_connected_computer_last_approver_recording() {
    let recordings: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/removals-other-v1.1/routes.json"
    ))
    .unwrap();
    let sample = recordings["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "last approver: connected computer self challenge")
        .unwrap();

    let request = &sample["request"];
    assert_eq!(request["method"], "POST");
    assert!(request["headers"].get("Authorization").is_none());
    let request_body: Value = serde_json::from_str(request["body"].as_str().unwrap()).unwrap();
    let account = request_body["account"].as_str().unwrap();
    let reply = &sample["reply"];
    let reply_body = reply["body"].as_str().unwrap();
    let recorded_warning = reply["headers"]["ck-last-approver"].as_str().unwrap();
    let challenge: RemovalChallenge = serde_json::from_str(reply_body).unwrap();
    let target = ConfirmedTarget {
        id: request_body["target_device_id"].as_str().unwrap().into(),
        ed25519: challenge.ed25519_pubkey_hex,
        fingerprint: challenge.target_approval_fingerprint,
    };

    // The loopback server supplies HTTP framing, not the worker's proxy or
    // cache headers. The challenge body and public keys are replayed unchanged.
    let replay = |body: &str, warning| {
        let expected = request_body.clone();
        let mut step = Step::post(request["path"].as_str().unwrap(), Value::Null)
            .bearer(None)
            .check(move |request| assert_eq!(request.body, expected));
        step.status = reply["status"].as_u64().unwrap().try_into().unwrap();
        step.raw_body = Some(body.to_owned());
        match warning {
            Some(value) => step.last_approver(value),
            None => step,
        }
    };

    // Only the first row is the recorded warning. The other rows change only
    // the header; the final refusal instead changes only the transcript.
    let warnings = [
        (Some(recorded_warning), true),
        (None, false),
        (Some("false"), false),
        (Some("True"), false),
        (Some("1"), false),
        (Some(""), false),
        (Some("true, false"), false),
    ];
    let invalid = reply_body.replacen(&challenge.transcript, "wrong transcript", 1);
    let server = Server::new(
        warnings
            .iter()
            .map(|&(header, _)| replay(reply_body, header))
            .chain(std::iter::once(replay(&invalid, Some(recorded_warning))))
            .collect(),
    );
    let http = Http::new(&server.url).unwrap();
    for (header, expected) in warnings {
        let (id, transcript, warns) = check_self_challenge(&http, account, &target).unwrap();
        assert_eq!(id, challenge.challenge_id);
        assert_eq!(transcript.as_str(), challenge.transcript);
        assert_eq!(warns, expected, "CK-Last-Approver: {header:?}");
    }
    assert!(matches!(
        check_self_challenge(&http, account, &target),
        Err(Failure::Invalid(message)) if message == "challenge or view context does not match the requested card"
    ));
    assert_eq!(server.finish(), warnings.len() + 1);
}

#[test]
fn self_revoke_is_bearer_free_and_signature_verified() {
    let device = DeviceKeypair::generate().unwrap();
    let v = removal(&device, "pending");
    let c = d_challenge(&v, &device, "authorize");
    let server = Server::new(vec![Step::post("/v1/device/removals/self/challenge", &c).bearer(None).check({ let id = device.public().to_hex(); move |r| assert_eq!(r.body, json!({"account":ACCOUNT,"target_roster":"rendezvous","target_device_id":id,"actor_key_id":"-","kind":"revoke"})) }),
        Step::post("/v1/device/removals/self", json!({"removal":removal(&device,"retiring")})).bearer(None).check(signature_check(&device, &c.transcript, "signature"))]);
    let result = self_revoke(
        &Http::new(&server.url).unwrap(),
        &device,
        ACCOUNT,
        &confirmed_removal_target(&v),
        false,
        || Ok(()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(result.state, "retiring");
    assert_eq!(server.finish(), 2);
}

#[test]
fn devices_list_reads_combined_views_and_removal_pagination() {
    let device = DeviceKeypair::generate().unwrap();
    let v = removal(&device, "pending");
    let server = Server::new(vec![
        Step::get(
            "/v1/device/approvals",
            json!({"enrollments":[view(&device,"pending")],"cursor":null}),
        )
        .bearer(Some("device-secret")),
        Step::get(
            "/v1/device/removals",
            json!({"removals":[v],"cursor":"next page"}),
        )
        .bearer(Some("device-secret")),
        Step::get(
            "/v1/device/removals?cursor=next+page",
            json!({"removals":[],"cursor":null}),
        )
        .bearer(Some("device-secret")),
    ]);
    let http = Http::new(&server.url).unwrap();
    let approvals: Approvals = http
        .request("v1/device/approvals", Some("device-secret"), None)
        .unwrap()
        .value;
    assert_eq!(approvals.enrollments.len(), 1);
    assert_eq!(removal_list(&http, "device-secret").unwrap().len(), 1);
    assert_eq!(server.finish(), 3);
}

fn registry_card(device: &DeviceKeypair) -> crate::store::RegistryRemovalCard {
    crate::store::RegistryRemovalCard {
        public_key: device.public(),
        ed25519_pubkey_hex: device.require_cloud_signing_key().unwrap().public_key_hex(),
        name: "Office computer".into(),
        platform: "linux".into(),
        serves: true,
    }
}

#[test]
fn other_device_initiation_confirms_before_human_request_on_new_and_legacy_clouds() {
    for (rotate, legacy) in [(false, false), (true, false), (false, true), (true, true)] {
        let actor = DeviceKeypair::generate().unwrap();
        let target = DeviceKeypair::generate().unwrap();
        let mut v = removal(&target, "pending");
        v.kind = if rotate { "rotate-token" } else { "revoke" }.into();
        let c = d_challenge(&v, &actor, "authorize");
        let admin = if rotate {
            "/v1/device/rotate-token"
        } else {
            "/v1/device/revoke"
        };
        let mut steps = vec![Step::post(
            admin,
            if legacy {
                json!({"ok":true})
            } else {
                json!({"status":"pending","removal":v})
            },
        )
        .bearer(Some("human-secret"))
        .check({
            let id = target.public().to_hex();
            move |r| assert_eq!(r.body, json!({"x25519_pubkey_hex":id}))
        })];
        if !legacy {
            steps.push(
                Step::post(&format!("/v1/device/removals/{ID}/challenge"), &c)
                    .bearer(Some("device-secret")),
            );
            let mut decided = v.clone();
            decided.state = "retiring".into();
            steps.push(
                Step::post(
                    &format!("/v1/device/removals/{ID}/authorize"),
                    json!({"removal":decided}),
                )
                .bearer(Some("device-secret"))
                .check(signature_check(&actor, &c.transcript, "signature")),
            );
        }
        let server = Server::new(steps);
        let http = Http::new(&server.url).unwrap();
        let confirmed =
            confirm_registry_card(registry_card(&target), Cursor::new(v.validate().unwrap()))
                .unwrap();
        let result = initiate_removal(
            &http,
            "human-secret",
            "device-secret",
            &actor,
            ACCOUNT,
            &confirmed,
            rotate,
        )
        .unwrap();
        assert_eq!(result.is_none(), legacy);
        assert_eq!(server.finish(), if legacy { 1 } else { 3 });
    }
}

#[test]
fn mistyped_removal_code_sends_nothing_even_to_legacy_admin_routes() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let server = Server::new(vec![]);
    let http = Http::new(&server.url).unwrap();
    let code = view(&target, "pending").validate().unwrap();
    let wrong = if code == "0000-0000-0000" {
        "111111111111"
    } else {
        "000000000000"
    };
    let result =
        confirm_registry_card(registry_card(&target), Cursor::new(wrong)).and_then(|confirmed| {
            initiate_removal(
                &http,
                "human-secret",
                "device-secret",
                &actor,
                ACCOUNT,
                &confirmed,
                false,
            )
        });
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("code comparison refused"));
    assert_eq!(server.finish(), 0);
}

#[test]
fn changed_admin_target_key_refuses_before_any_d_challenge() {
    let actor = DeviceKeypair::generate().unwrap();
    let target = DeviceKeypair::generate().unwrap();
    let mut changed = removal(&target, "pending");
    changed.ed25519_pubkey_hex = actor.require_cloud_signing_key().unwrap().public_key_hex();
    changed.target_approval_fingerprint = fingerprint_code(
        "rendezvous",
        &changed.target_device_id,
        &changed.ed25519_pubkey_hex,
        changed.x25519_pubkey_hex.as_deref(),
    )
    .unwrap()
    .0;
    let server = Server::new(vec![Step::post(
        "/v1/device/revoke",
        json!({"status":"pending","removal":changed}),
    )
    .bearer(Some("human-secret"))]);
    let confirmed = confirm_registry_card(
        registry_card(&target),
        Cursor::new(view(&target, "pending").validate().unwrap()),
    )
    .unwrap();
    let result = initiate_removal(
        &Http::new(&server.url).unwrap(),
        "human-secret",
        "device-secret",
        &actor,
        ACCOUNT,
        &confirmed,
        false,
    );
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("full keys/code just confirmed"));
    assert_eq!(server.finish(), 1);
}

#[tokio::test]
async fn daemon_bad_code_cannot_renew_sign_or_post_for_either_kind_or_decision() {
    let device = Arc::new(DeviceKeypair::generate().unwrap());
    let dir = Dir::new();
    let token = format!(
        "{}.seal",
        URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "account_id":ACCOUNT, "x25519_pubkey_hex":device.public().to_hex(),
                "token_id":ID, "token_version":"1", "expires_at_ms":"1"
            }))
            .unwrap()
        )
    );
    let bearer: &'static str = Box::leak(token.clone().into_boxed_str());
    write_credential(
        &dir.credential(),
        &RendezvousCredential {
            device_token: token,
            account_signing_key: AccountSigningKeyPair::from_seed("account-key", [7; 32]).pin(),
            device_joined: vec![],
            acked_device_fingerprints: vec![],
            tombstones: vec![],
        },
    )
    .unwrap();
    for kind in ["join", "removal"] {
        for decision in ["approve", "cancel"] {
            let enrollment = view(&device, "pending");
            let removal = removal(&device, "pending");
            let id = if kind == "join" {
                &enrollment.enrollment_id
            } else {
                &removal.removal_id
            };
            let mut bad = enrollment.validate().unwrap().replace('-', "");
            bad.replace_range(..1, if &bad[..1] == "0" { "1" } else { "0" });
            let request = json!({"method":crate::device_approvals::ANSWER,"params":{"kind":kind,"id":id,"decision":decision,"code":bad}});
            let server = Server::new(vec![
                Step::get(
                    "/v1/device/approvals",
                    json!({"enrollments":[enrollment],"cursor":null}),
                )
                .bearer(Some(bearer)),
                Step::get(
                    "/v1/device/removals",
                    json!({"removals":[removal],"cursor":null}),
                )
                .bearer(Some(bearer)),
            ]);
            let cloud = crate::device_approvals::Cloud::new(
                dir.source_with(device.clone()),
                server.url.clone(),
                Arc::new(crate::rdv_renew::production(
                    dir.source_with(device.clone()),
                    &server.url,
                )),
            );
            let result = crate::device_approvals::answer(
                Some(&cloud),
                Some(&subc_protocol::Principal::Direct),
                &request,
                |_| async { panic!("bad code must not prompt") },
                std::future::pending(),
            )
            .await;
            assert!(
                matches!(
                    result,
                    subc_client_rs::HandlerOutcome::ErrorWithDetail { ref code, ref detail, .. }
                        if code == "fed_bad_request" && detail["reason"] == "code_mismatch"
                ),
                "{result:?}"
            );
            assert_eq!(
                server.finish(),
                2,
                "only authenticated list GETs are allowed, even with an expired credential"
            );
        }
    }
}

fn daemon_cloud(
    h: &crate::rdv_renew::tests::Harness,
    server: &Server,
) -> crate::device_approvals::Cloud {
    crate::device_approvals::Cloud::new(h.secrets.clone(), server.url.clone(), h.renewal.clone())
}

async fn daemon_read(cloud: &crate::device_approvals::Cloud) -> subc_client_rs::HandlerOutcome {
    crate::device_approvals::read(
        Some(cloud),
        Some(&subc_protocol::Principal::Direct),
        &json!({"method":crate::device_approvals::READ,"params":{}}),
    )
    .await
}

fn empty_approval_lists(bearer: &'static str) -> Vec<Step> {
    vec![
        Step::get(
            "/v1/device/approvals",
            json!({"enrollments":[],"cursor":null}),
        )
        .bearer(Some(bearer)),
        Step::get("/v1/device/removals", json!({"removals":[],"cursor":null})).bearer(Some(bearer)),
    ]
}

/// The service can list an entry that this version doesn't know, for example with a new way to
/// sign in. It is counted while it waits. The others can be seen and answered.
#[tokio::test]
async fn daemon_read_counts_what_it_cannot_read_and_shows_the_rest() {
    // Constructed: pending, settled, invalid and foreign rows from one list read.
    const OTHER: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB1";
    let h = crate::rdv_renew::tests::Harness::new(60 * 86_400_000);
    let device = DeviceKeypair::generate().unwrap();
    let account = h.secrets.account_id().unwrap().unwrap();
    let token = h.original.device_token.clone();
    let bearer: &'static str = Box::leak(token.into_boxed_str());
    let join = |change: &dyn Fn(&mut Value)| {
        let mut row = json!(view(&device, "pending"));
        row["account"] = json!(account);
        change(&mut row);
        row
    };
    let gone = |change: &dyn Fn(&mut Value)| {
        let mut row = json!(removal(&device, "pending"));
        row["account"] = json!(account);
        change(&mut row);
        row
    };
    let lists = || {
        vec![
            Step::get(
                "/v1/device/approvals",
                json!({"cursor": null, "enrollments": [
                    join(&|_| {}),
                    join(&|row| {
                        row["enrollment_id"] = json!(OTHER);
                        row["signin_method"] = json!("carrier_pigeon");
                    }),
                    join(&|row| row["fingerprint"] = json!("00".repeat(32))),
                ]}),
            )
            .bearer(Some(bearer)),
            Step::get(
                "/v1/device/removals",
                json!({"cursor": null, "removals": [
                    gone(&|_| {}),
                    gone(&|row| row["new_member"] = json!(true)),
                    // Over, so it asks nothing of anybody.
                    gone(&|row| {
                        row["state"] = json!("removed");
                        row["new_member"] = json!(true);
                    }),
                    gone(&|row| row["state"] = json!("removed")),
                    gone(&|row| {
                        row["state"] = json!("removed");
                        row["account"] = json!(OTHER);
                    }),
                ]}),
            )
            .bearer(Some(bearer)),
        ]
    };
    let server = Server::new(lists().into_iter().chain(lists()).chain(lists()).collect());
    let cloud = daemon_cloud(&h, &server);
    let subc_client_rs::HandlerOutcome::Response(before) = daemon_read(&cloud).await else {
        panic!("the readable requests are listed");
    };
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let cloud = cloud.with_removal_view_observer({
        let observed = observed.clone();
        move |view| observed.lock().unwrap().push(view.state.clone())
    });
    let subc_client_rs::HandlerOutcome::Response(reply) = daemon_read(&cloud).await else {
        panic!("the readable requests are listed");
    };
    assert_eq!(before, reply, "observation does not change the card reply");
    assert_eq!(*observed.lock().unwrap(), ["pending", "removed"]);
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    let kinds: Vec<_> = reply["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|card| card["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["join", "removal"]);
    assert_eq!(reply["unreadable"], 3);

    let refused = crate::device_approvals::answer(
        Some(&cloud),
        Some(&subc_protocol::Principal::Direct),
        &json!({"params": {"kind": "join", "id": OTHER, "decision": "cancel"}}),
        |_| async { panic!("nobody is asked about what can't be read") },
        std::future::pending(),
    )
    .await;
    assert!(
        matches!(
            refused,
            subc_client_rs::HandlerOutcome::ErrorWithDetail { ref detail, .. }
                if detail["reason"] == "unreadable"
        ),
        "{refused:?}"
    );
    assert_eq!(server.finish(), 6, "nothing was signed or sent");
}

#[tokio::test]
async fn daemon_repeated_valid_reads_make_zero_renewal_exchanges() {
    let h = crate::rdv_renew::tests::Harness::new(60 * 86_400_000);
    let bearer: &'static str = Box::leak(h.original.device_token.clone().into_boxed_str());
    let server = Server::new((0..10).flat_map(|_| empty_approval_lists(bearer)).collect());
    let cloud = daemon_cloud(&h, &server);
    for _ in 0..10 {
        assert!(matches!(
            daemon_read(&cloud).await,
            subc_client_rs::HandlerOutcome::Response(_)
        ));
    }
    assert_eq!(server.finish(), 20);
    assert_eq!(h.http.count(), 0);
    assert_eq!(
        h.secrets.credential().unwrap().device_token,
        h.original.device_token
    );
}

#[tokio::test]
async fn daemon_expired_read_renews_once_and_retries_once() {
    for expire_removal_list in [false, true] {
        let h = crate::rdv_renew::tests::Harness::new(-1);
        let old: &'static str = Box::leak(h.original.device_token.clone().into_boxed_str());
        let replacement: &'static str = Box::leak(h.success().into_boxed_str());
        let mut steps = Vec::new();
        if expire_removal_list {
            steps.push(
                Step::get(
                    "/v1/device/approvals",
                    json!({"enrollments":[],"cursor":null}),
                )
                .bearer(Some(old)),
            );
        }
        steps.push(
            Step::get(
                if expire_removal_list {
                    "/v1/device/removals"
                } else {
                    "/v1/device/approvals"
                },
                Value::Null,
            )
            .bearer(Some(old))
            .refusal(401, "device_token_expired"),
        );
        steps.extend(empty_approval_lists(replacement));
        let server = Server::new(steps);
        assert!(matches!(
            daemon_read(&daemon_cloud(&h, &server)).await,
            subc_client_rs::HandlerOutcome::Response(_)
        ));
        assert_eq!(server.finish(), if expire_removal_list { 4 } else { 3 });
        assert_eq!(h.http.count(), 2, "one renewal challenge and one proof");
        assert_eq!(h.secrets.credential().unwrap().device_token, replacement);
    }
}

#[tokio::test]
async fn daemon_read_after_timer_renewal_reuses_token() {
    for expired_refusal_in_flight in [false, true] {
        let h = crate::rdv_renew::tests::Harness::new(-1);
        let replacement: &'static str = Box::leak(h.success().into_boxed_str());
        let mut steps = Vec::new();
        if expired_refusal_in_flight {
            let old: &'static str = Box::leak(h.original.device_token.clone().into_boxed_str());
            let timer = h.renewal.clone();
            let runtime = tokio::runtime::Handle::current();
            steps.push(
                Step::get("/v1/device/approvals", Value::Null)
                    .bearer(Some(old))
                    .check(move |_| {
                        assert_eq!(
                            runtime.block_on(timer.check(false)),
                            crate::rdv_renew::CheckOutcome::Usable
                        );
                    })
                    .refusal(401, "device_token_expired"),
            );
        } else {
            assert_eq!(
                h.renewal.check(false).await,
                crate::rdv_renew::CheckOutcome::Usable
            );
            assert_eq!(h.http.count(), 2);
        }
        steps.extend(empty_approval_lists(replacement));
        let server = Server::new(steps);
        assert!(matches!(
            daemon_read(&daemon_cloud(&h, &server)).await,
            subc_client_rs::HandlerOutcome::Response(_)
        ));
        assert_eq!(
            server.finish(),
            if expired_refusal_in_flight { 3 } else { 2 }
        );
        assert_eq!(
            h.http.count(),
            2,
            "reuse the timer's renewal, even in forced recovery"
        );
    }
}

#[tokio::test]
async fn daemon_approval_replaces_the_timer_token_if_it_is_rejected() {
    use crate::device_approvals::{Backend, Pending};
    use crate::rdv_renew::tests::{reply, token, Harness};

    for action in [false, true] {
        let h = Harness::new(-1);
        let rejected: &'static str = Box::leak(h.success().into_boxed_str());
        assert_eq!(
            h.renewal.check(false).await,
            crate::rdv_renew::CheckOutcome::Usable
        );
        let expiry = 1_900_000_000_000;
        let replacement: &'static str = Box::leak(token(&h.keypair, expiry).into_boxed_str());
        h.http.push(Ok(reply(
            200,
            json!({"challenge_id":CHALLENGE,"nonce":NONCE,"expires_at_ms":"2000000000000"}),
        )));
        h.http.push(Ok(reply(
            200,
            json!({"device_token":replacement,"token_expires_at_ms":expiry.to_string()}),
        )));
        let target = DeviceKeypair::generate().unwrap();
        let enrollment = view(&target, "pending");
        let challenge_path = format!("/v1/device/approvals/{ID}/challenge");
        let mut steps = vec![if action {
            Step::post(&challenge_path, Value::Null)
        } else {
            Step::get("/v1/device/approvals", Value::Null)
        }
        .bearer(Some(rejected))
        .refusal(401, "device_token_expired")];
        if action {
            let challenge = a_challenge(&enrollment, &h.keypair, "approve");
            steps.push(Step::post(&challenge_path, challenge).bearer(Some(replacement)));
            steps.push(
                Step::post(
                    &format!("/v1/device/approvals/{ID}/approve"),
                    json!({"enrollment":view(&target, "active")}),
                )
                .bearer(Some(replacement)),
            );
        } else {
            steps.extend(empty_approval_lists(replacement));
        }
        let server = Server::new(steps);
        let cloud = daemon_cloud(&h, &server);
        if action {
            assert!(cloud.submit(Pending::Join(enrollment), true).await.is_ok());
        } else {
            assert!(matches!(
                daemon_read(&cloud).await,
                subc_client_rs::HandlerOutcome::Response(_)
            ));
        }
        assert_eq!(server.finish(), 3);
        assert_eq!(
            h.http.count(),
            4,
            "the rejected replacement must itself renew"
        );
        assert_eq!(h.secrets.token().unwrap(), replacement);
    }
}

#[tokio::test]
async fn daemon_renewal_refusal_preserves_typed_delay_and_shared_backoff() {
    for timer_first in [false, true] {
        for (cloud_code, status, proof_stage) in [
            ("challenge_limit", 429, false),
            ("rate_limited", 429, true),
            ("renewal_unavailable", 503, false),
        ] {
            let h = crate::rdv_renew::tests::Harness::new(-1);
            if proof_stage {
                h.http.push(Ok(crate::rdv_renew::tests::reply(
                    200,
                    json!({"challenge_id":CHALLENGE,"nonce":NONCE,"expires_at_ms":"2000000000000"}),
                )));
            }
            let mut reply = crate::rdv_renew::tests::reply(
                status,
                json!({"error":cloud_code,"retry_after_s":60}),
            );
            if status == 503 {
                reply.body = b"<html>unavailable</html>".to_vec();
            }
            reply.retry_after_s = Some(120);
            h.http.push(Ok(reply));
            if timer_first {
                assert!(matches!(
                    h.renewal.check(false).await,
                    crate::rdv_renew::CheckOutcome::RetryAt(_)
                ));
            }
            let old: &'static str = Box::leak(h.original.device_token.clone().into_boxed_str());
            let server = Server::new(
                (0..2)
                    .map(|_| {
                        Step::get("/v1/device/approvals", Value::Null)
                            .bearer(Some(old))
                            .refusal(401, "device_token_expired")
                    })
                    .collect(),
            );
            let cloud = daemon_cloud(&h, &server);
            for _ in 0..2 {
                let subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. } =
                    daemon_read(&cloud).await
                else {
                    panic!("renewal rate limit must be typed");
                };
                assert_eq!(code, "fed_device_approval_refused");
                assert_eq!(detail["cloud_code"], cloud_code);
                assert_eq!(detail["http_status"], status);
                assert!((61..=120).contains(&detail["retry_after_s"].as_u64().unwrap()));
            }
            assert_eq!(server.finish(), 2, "no list retry when renewal was refused");
            assert!(matches!(
                h.renewal.check(false).await,
                crate::rdv_renew::CheckOutcome::RetryAt(_)
            ));
            assert_eq!(
                h.http.count(),
                if proof_stage { 2 } else { 1 },
                "all paths honour the same renewal deadline"
            );
            assert_eq!(
                h.secrets.credential().unwrap().device_token,
                h.original.device_token
            );
        }
    }
}

#[tokio::test]
async fn daemon_actions_use_current_token_and_renew_only_on_expiry() {
    for kind in ["join", "removal"] {
        for approve in [false, true] {
            for expired_stage in [None, Some("challenge"), Some("proof")] {
                let h = crate::rdv_renew::tests::Harness::new(60 * 86_400_000);
                let target = DeviceKeypair::generate().unwrap();
                let enrollment = view(&target, "pending");
                let removal = removal(&target, "pending");
                let old: &'static str = Box::leak(h.original.device_token.clone().into_boxed_str());
                let bearer: &'static str = if expired_stage.is_some() {
                    Box::leak(h.success().into_boxed_str())
                } else {
                    old
                };
                let (route, action, challenge, decided, code) = if kind == "join" {
                    let action = if approve { "approve" } else { "cancel" };
                    let challenge = a_challenge(&enrollment, &h.keypair, action);
                    (
                        "approvals",
                        action,
                        serde_json::to_value(&challenge).unwrap(),
                        json!({"enrollment":view(&target, if approve { "active" } else { "cancelled" })}),
                        enrollment.validate().unwrap(),
                    )
                } else {
                    let action = if approve { "authorize" } else { "cancel" };
                    let challenge = d_challenge(&removal, &h.keypair, action);
                    let mut decided = removal.clone();
                    decided.state = if approve { "retiring" } else { "cancelled" }.into();
                    (
                        "removals",
                        action,
                        serde_json::to_value(&challenge).unwrap(),
                        json!({"removal":decided}),
                        removal.validate().unwrap(),
                    )
                };
                let challenge_path = format!("/v1/device/{route}/{ID}/challenge");
                let proof_path = format!("/v1/device/{route}/{ID}/{action}");
                let transcript = challenge["transcript"].as_str().unwrap();
                let mut steps = vec![
                    Step::get("/v1/device/approvals", json!({"enrollments":if kind == "join" { vec![enrollment] } else { vec![] },"cursor":null})).bearer(Some(old)),
                    Step::get("/v1/device/removals", json!({"removals":if kind == "removal" { vec![removal] } else { vec![] },"cursor":null})).bearer(Some(old)),
                ];
                if let Some(stage) = expired_stage {
                    if stage == "proof" {
                        steps.push(Step::post(&challenge_path, &challenge).bearer(Some(old)));
                        steps.push(
                            Step::post(&proof_path, Value::Null)
                                .bearer(Some(old))
                                .check(signature_check(&h.keypair, transcript, "signature"))
                                .refusal(401, "device_token_expired"),
                        );
                    } else {
                        steps.push(
                            Step::post(&challenge_path, Value::Null)
                                .bearer(Some(old))
                                .refusal(401, "device_token_expired"),
                        );
                    }
                }
                steps.push(Step::post(&challenge_path, &challenge).bearer(Some(bearer)));
                steps.push(
                    Step::post(&proof_path, &decided)
                        .bearer(Some(bearer))
                        .check(signature_check(&h.keypair, transcript, "signature")),
                );
                let count = steps.len();
                let server = Server::new(steps);
                let cloud = daemon_cloud(&h, &server);
                let prompts = std::sync::atomic::AtomicUsize::new(0);
                let reply = crate::device_approvals::answer(
                    Some(&cloud), Some(&subc_protocol::Principal::Direct),
                    &json!({"params":{"kind":kind,"id":ID,"decision":if approve { "approve" } else { "cancel" },"code":code.replace('-', "")}}),
                    |_| { prompts.fetch_add(1, Ordering::SeqCst); async { Ok(()) } },
                    std::future::pending(),
                ).await;
                assert!(
                    matches!(reply, subc_client_rs::HandlerOutcome::Response(_)),
                    "{reply:?}"
                );
                assert_eq!(server.finish(), count);
                // Cancelling a join only keeps a device out, so it doesn't ask.
                assert_eq!(
                    prompts.load(Ordering::SeqCst),
                    usize::from(approve || kind == "removal")
                );
                // The service reports the join only once the device has
                // collected its sign-in, after the approval.
                let store = h.secrets.store_for_test();
                store
                    .rdv_insert_join_notice("join", target.public(), "Phone", "ios", "1", ID)
                    .unwrap();
                assert_eq!(
                    store.rdv_ack_outbox().unwrap().len(),
                    usize::from(kind == "join" && approve),
                    "only a person who let the device in has answered for it"
                );
                assert_eq!(h.http.count(), if expired_stage.is_some() { 2 } else { 0 });
            }
        }
    }
}

#[tokio::test]
async fn daemon_action_revocation_and_repeated_expiry_refuse_without_extra_renewal() {
    use crate::device_approvals::{Backend, Pending};
    for code in ["revoked", "device_token_revoked", "device_token_expired"] {
        let h = crate::rdv_renew::tests::Harness::new(-1);
        let target = DeviceKeypair::generate().unwrap();
        let row = Pending::Join(view(&target, "pending"));
        let old: &'static str = Box::leak(h.original.device_token.clone().into_boxed_str());
        let mut steps =
            vec![
                Step::post(&format!("/v1/device/approvals/{ID}/challenge"), Value::Null)
                    .bearer(Some(old))
                    .refusal(401, code),
            ];
        if code == "device_token_expired" {
            let replacement: &'static str = Box::leak(h.success().into_boxed_str());
            steps.push(
                Step::post(&format!("/v1/device/approvals/{ID}/challenge"), Value::Null)
                    .bearer(Some(replacement))
                    .refusal(401, code),
            );
        }
        let count = steps.len();
        let server = Server::new(steps);
        let reply = daemon_cloud(&h, &server).submit(row, true).await;
        let Err(subc_client_rs::HandlerOutcome::ErrorWithDetail {
            code: local_code,
            detail,
            ..
        }) = reply
        else {
            panic!("action refusal must remain typed");
        };
        assert_eq!(local_code, "fed_device_approval_refused");
        assert_eq!(detail["cloud_code"], code);
        assert_eq!(server.finish(), count);
        assert_eq!(
            h.http.count(),
            if code == "device_token_expired" { 2 } else { 0 }
        );
    }
}

#[tokio::test]
async fn daemon_enrollment_guides_a_still_signed_in_computer_and_resumes_with_the_known_key() {
    let dir = Dir::new();
    let (device, key, public) = install_keys(&dir);
    let ready = view(&device, "active");
    let challenge = p_challenge(&ready, "collect");
    let mut credential = active();
    credential.device_token = format!(
        "{}.seal",
        URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "account_id": ACCOUNT,
                "x25519_pubkey_hex": device.public().to_hex(),
                "token_id": "installed",
            }))
            .unwrap()
        ),
    );
    let installed_token = credential.device_token.clone();
    let collect =
        |reply| {
            [
                Step::get(&path(""), status(&ready)),
                Step::post(&path("/proof/challenge"), &challenge),
                Step::post(&path("/collect"), EnrollmentSuccess::Active(reply)).check(
                    signature_check(&device, &challenge.transcript, "ed25519_sig_hex"),
                ),
            ]
        };
    let mut reset = credential.clone();
    reset.account_signing_key = AccountSigningKeyPair::from_seed("reset-key", [8; 32]).pin();
    let server = Server::new(
        collect(reset)
            .into_iter()
            .chain(collect(credential.clone()))
            .collect(),
    );
    let pending_path = rdv_pending::pending_path(&dir.credential());
    // Write the historical format, not bytes emitted by the new serializer.
    let raw = serde_json::to_vec(&json!({
        "enrollment":view(&device, "pending"), "enrollment_token":"enrollment-secret",
        "control_url":server.url, "push_seal_pubkey_hex":public,
    }))
    .unwrap();
    atomic_replace(&pending_path, &raw).unwrap();
    let source = dir.secrets();
    let previous = crate::rdv_renew::tests::token(&device, 1_900_000_000_000);
    source
        .publish_sign_in(previous.clone(), credential.account_signing_key)
        .unwrap();
    let context = Arc::new(
        crate::secret_ops::Context::new(
            source.clone(),
            key.clone(),
            &server.url,
            true,
            dir.0.join("store.db"),
            Arc::new(crate::rdv_renew::production(source.clone(), &server.url)),
        )
        .unwrap(),
    );
    let refused = context
        .handle(
            crate::secret_ops::ENROLL,
            Some(&subc_protocol::Principal::Direct),
            json!({"resume":true}),
        )
        .await;
    assert!(
        matches!(refused, subc_client_rs::HandlerOutcome::Error { ref code, ref message }
        if code == "fed_operation_failed" && message.contains("This computer is still signed in, so it can't accept a new key. Stop and ask for help.")
            && !message.contains("accept-new-key")),
        "{refused:?}"
    );
    assert_eq!(source.token().unwrap(), previous);
    let reply = context
        .handle(
            crate::secret_ops::ENROLL,
            Some(&subc_protocol::Principal::Direct),
            json!({"resume":true}),
        )
        .await;
    let subc_client_rs::HandlerOutcome::Response(bytes) = reply else {
        panic!("daemon did not install staged enrollment: {reply:?}");
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"state":"active"})
    );
    assert_eq!(source.credential().unwrap().device_token, installed_token);
    assert_eq!(
        source
            .push_key(&key, None)
            .unwrap()
            .unwrap()
            .public()
            .to_hex(),
        public
    );
    assert!(!pending_path.exists());
    assert!(!enrollment_transition_path(&dir.credential()).exists());
    assert_eq!(server.finish(), 6);
}

type RemovalLookupPark = (PathBuf, Box<dyn FnOnce() + Send>);

/// Test-only parks for the other-computer removal preflight, keyed by store path
/// so concurrent tests that never install one are unaffected.
static REMOVAL_LOOKUP_PARKS: std::sync::Mutex<Vec<RemovalLookupPark>> =
    std::sync::Mutex::new(Vec::new());

/// Runs the park installed for `store_path`, if any, just before the removal
/// preflight opens the store.
pub(super) fn park_removal_store_lookup(store_path: &Path) {
    let park = {
        let mut parks = REMOVAL_LOOKUP_PARKS.lock().unwrap();
        parks
            .iter()
            .position(|(path, _)| path == store_path)
            .map(|index| parks.remove(index).1)
    };
    if let Some(park) = park {
        park();
    }
}

/// The removal preflight opens SQLite connections, so it must not run on the
/// async worker that serves the request: a slow store would stall every other
/// task on that worker. The park below holds the store lookup until the test's
/// own task (on the same single-threaded runtime) releases it, which only
/// happens if the lookup runs off the runtime thread. The park's timeout is a
/// hang guard for the failing case.
#[test]
fn removal_preflight_store_lookup_runs_off_the_async_worker_and_refuses_before_renewal() {
    let dir = Dir::new();
    let device = DeviceKeypair::generate().unwrap();
    let key = dir.0.join("device.key");
    device.save(&key).unwrap();
    let server = Server::new(Vec::new());
    let source = dir.source_with(Arc::new(device));
    let store_path = dir.0.join("store.db");
    let context = Arc::new(
        crate::secret_ops::Context::new(
            source.clone(),
            key,
            &server.url,
            true,
            store_path.clone(),
            Arc::new(crate::rdv_renew::production(source, &server.url)),
        )
        .unwrap(),
    );
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let released_while_parked = Arc::new(AtomicBool::new(false));
    let observed = released_while_parked.clone();
    REMOVAL_LOOKUP_PARKS.lock().unwrap().push((
        store_path,
        Box::new(move || {
            let _ = entered_tx.send(());
            let released = release_rx.recv_timeout(Duration::from_secs(30)).is_ok();
            observed.store(released, Ordering::SeqCst);
        }),
    ));
    let other = DeviceKeypair::generate().unwrap().public().to_hex();
    let reply = test_runtime().block_on(async move {
        let request = tokio::spawn(async move {
            context
                .handle(
                    crate::secret_ops::REMOVE,
                    Some(&subc_protocol::Principal::Direct),
                    json!({
                        "target": other,
                        "account_token": "account-proof",
                        "code": "1234-5678-9012",
                    }),
                )
                .await
        });
        entered_rx.await.unwrap();
        // This task only runs here while the lookup is parked when the lookup
        // left the runtime thread.
        let _ = release_tx.send(());
        request.await.unwrap()
    });
    assert!(
        released_while_parked.load(Ordering::SeqCst),
        "the removal preflight blocked the async worker"
    );
    assert!(
        matches!(
            reply,
            subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_bad_request"
        ),
        "{reply:?}"
    );
    // A refused preflight never reaches credential renewal or the cloud.
    assert_eq!(server.finish(), 0);
}

/// The service's answer to an approve or cancel counts only when it names the card that
/// was signed for and shows the action applied.
#[test]
fn an_answer_about_another_enrollment_is_not_success() {
    let device = DeviceKeypair::generate().unwrap();
    let pending = view(&device, "pending");
    let with_state = |state: &str| {
        let mut v = pending.clone();
        v.state = state.into();
        v
    };
    assert!(answered(&pending, "approve", with_state("active")).is_ok());
    assert!(answered(&pending, "cancel", with_state("cancelled")).is_ok());
    // Still pending, or the other action's result.
    // The signed request arrived, so it may have counted.
    assert!(matches!(
        answered(&pending, "approve", pending.clone()),
        Err(Failure::Unconfirmed)
    ));
    assert!(answered(&pending, "cancel", with_state("active")).is_err());
    let mut other = with_state("active");
    other.enrollment_id = "01ARZ3NDEKTSV4RRFFQ69G5FB3".into();
    assert!(answered(&pending, "approve", other).is_err());
    let mut other_account = with_state("active");
    other_account.account = "01ARZ3NDEKTSV4RRFFQ69G5FB1".into();
    assert!(answered(&pending, "approve", other_account).is_err());
}

/// The joining computer's half of a computer pair, driven as `ck
/// account` drives it: material, proofs, adopt, then status until the credential is in.
mod join_flow {
    use super::*;

    use crate::pair_join::{ADOPT, CANCEL, ENROLL, MATERIAL, PROOFS, REFUSED, STATUS};
    use ed25519_dalek::SigningKey;
    use fed_core::rdv::{
        approval_wire::PairMachine,
        device_approval::{
            Challenge, PairApprovalFingerprint, PairMetadata, PairProof, PairProofTag,
        },
    };
    use subc_protocol::Principal;

    const FLOW: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB0";
    const MACHINE_KEY_ID: &str = "signing:ck-account-machine:1";

    /// The vault, holding (or not) this computer's account machine key.
    enum MachineVault {
        Key(Option<String>),
        Refusal(Value),
        /// A key, and what Agents and Projects answers.
        EverHere(String, Value),
    }

    #[async_trait::async_trait]
    impl crate::subc::LocalManagementCall for MachineVault {
        async fn call_management(
            &self,
            module: &str,
            body: Vec<u8>,
            _: Duration,
        ) -> Result<Vec<u8>, String> {
            let request: Value = serde_json::from_slice(&body).unwrap();
            if module == "entorhinal" {
                assert_eq!(request, json!({"method":"agents.ever_here","params":{}}));
                let reply = match self {
                    Self::EverHere(_, reply) => reply.clone(),
                    _ => json!({"result":{}}),
                };
                return Ok(serde_json::to_vec(&reply).unwrap());
            }
            assert_eq!(module, crate::subc::VAULT_MODULE_ID);
            assert_eq!(request["params"]["credential_id"], MACHINE_KEY_ID);
            let result = match (request["method"].as_str().unwrap(), self) {
                ("credential.status", Self::Key(Some(_)) | Self::EverHere(..)) => {
                    json!({"record_version": 1})
                }
                ("credential.status", Self::Key(None)) => json!({"last_error_code": "not_found"}),
                ("credential.status", Self::Refusal(error)) => json!({"error": error}),
                ("credential.public_key", Self::Key(Some(public)) | Self::EverHere(public, _)) => {
                    json!({"public_key_hex": public})
                }
                (method, _) => panic!("unexpected vault request {method}"),
            };
            Ok(serde_json::to_vec(&json!({ "result": result })).unwrap())
        }
    }

    fn material_params() -> Value {
        json!({ "machine_key_id": MACHINE_KEY_ID })
    }

    fn ed25519_hex(seed: u8) -> String {
        hex::encode(
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .as_bytes(),
        )
    }

    fn pair_view(device: &DeviceKeypair, machine: &str, state: &str) -> EnrollmentView {
        let mut v = view(device, state);
        let x = device.public().to_hex();
        v.roster = "pair".into();
        // The name and platform `ck account` registered: the proofs request's name, and
        // this computer's platform as its material reports it.
        v.device_name = "Studio computer".into();
        v.platform = std::env::consts::OS.into();
        v.automatic_hold = None;
        v.machine = Some(PairMachine {
            key_id: "01ARZ3NDEKTSV4RRFFQ69G5FAZ".into(),
            ed25519_pubkey_hex: machine.into(),
        });
        v.fingerprint = PairApprovalFingerprint::new(
            machine.parse().unwrap(),
            x.parse().unwrap(),
            v.ed25519_pubkey_hex.parse().unwrap(),
        )
        .unwrap()
        .approval_fingerprint_hex();
        v
    }

    struct Harness {
        _dir: Dir,
        device: Arc<DeviceKeypair>,
        context: Arc<crate::secret_ops::Context>,
    }

    fn harness(url: &str, machine: Option<String>) -> Harness {
        harness_with_device(url, machine, Arc::new(DeviceKeypair::generate().unwrap()))
    }

    fn harness_with_device(
        url: &str,
        machine: Option<String>,
        device: Arc<DeviceKeypair>,
    ) -> Harness {
        harness_with_vault(url, MachineVault::Key(machine), device)
    }

    fn harness_with_vault(url: &str, vault: MachineVault, device: Arc<DeviceKeypair>) -> Harness {
        let dir = Dir::new();
        let source = dir.source_with(device.clone());
        let context = crate::secret_ops::Context::new(
            source.clone(),
            dir.0.join("device.key"),
            url,
            true,
            dir.0.join("store.db"),
            Arc::new(crate::rdv_renew::production(source, url)),
        )
        .unwrap()
        .with_modules(Arc::new(vault));
        Harness {
            _dir: dir,
            device,
            context: Arc::new(context),
        }
    }

    #[tokio::test]
    async fn join_copy_samples_match_management_replies() {
        use crate::{pair_join::COPY, replacement::DeviceCopyFacts};

        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../../../../test-vectors/join-copy-v1/cases.json"
        ))
        .unwrap();
        let mut bytes = [1; 65];
        bytes[33..].fill(2);
        let device = Arc::new(DeviceKeypair::from_secret_bytes(&bytes).unwrap());
        let h = harness_with_device("http://127.0.0.1:1", None, device);
        for (index, have_facts) in [(1, false), (0, true)] {
            if have_facts {
                h.context
                    .secrets
                    .install_device_copy_facts(DeviceCopyFacts {
                        system_id_hash: Some("A1".repeat(32)),
                        counts_since_ms: Some(1_800_000_060_000),
                    })
                    .unwrap();
            }
            let reply = call(&h, COPY, json!({})).await.unwrap();
            let sample: Value =
                serde_json::from_str(vectors[index]["stdout"].as_str().unwrap()).unwrap();
            assert_eq!(reply, sample);
        }
        // The old join_status used the same empty-parameter decoder as join_copy.
        let (code, refusal) = call(&h, COPY, json!({"with_waiting_date": true}))
            .await
            .unwrap_err();
        assert_eq!(code, REFUSED);
        assert_eq!(
            refusal,
            json!({
                "message": "invalid join parameters: unknown field `with_waiting_date`, there are no fields",
                "detail": {"reason": "invalid_request"},
            })
        );
    }

    async fn call(h: &Harness, operation: &str, params: Value) -> Result<Value, (String, Value)> {
        match h
            .context
            .handle(operation, Some(&Principal::Direct), params)
            .await
        {
            subc_client_rs::HandlerOutcome::Response(bytes) => {
                Ok(serde_json::from_slice(&bytes).unwrap())
            }
            subc_client_rs::HandlerOutcome::Error { code, message } => {
                Err((code, json!({ "message": message })))
            }
            subc_client_rs::HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail,
            } => Err((code, json!({ "message": message, "detail": detail }))),
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    /// The challenge reply `ck account` passes on, for this material, machine key and name.
    fn proofs_request(material: &Value, machine: &str, name: &str) -> Value {
        let s = |key: &str| material[key].as_str().unwrap().to_owned();
        let metadata = PairMetadata::new(
            name,
            &s("platform"),
            Some(&s("push_seal_pubkey_hex")),
            vec!["fed-serve".into()],
        )
        .unwrap();
        let fingerprint = PairApprovalFingerprint::new(
            machine.parse().unwrap(),
            s("x25519_pubkey_hex").parse().unwrap(),
            s("ed25519_pubkey_hex").parse().unwrap(),
        )
        .unwrap();
        json!({
            "account": ACCOUNT, "flow_id": FLOW, "challenge_id": CHALLENGE, "nonce": NONCE,
            "expires_at_ms": "2000000000000",
            "server_eph_x25519_pubkey": DeviceKeypair::generate().unwrap().public().to_hex(),
            "pair_approval_fingerprint": fingerprint.approval_fingerprint_hex(),
            "metadata_sha256": metadata.sha256_hex(),
            "machine_ed25519_pubkey_hex": machine, "name": name,
            "machine_key_id": MACHINE_KEY_ID,
        })
    }

    fn new_join_params(request: &str, machine: &str, connect_only: bool) -> Value {
        json!({"request":request, "machine_key_id":MACHINE_KEY_ID,
            "machine_public_key":machine, "name":"Studio computer",
            "system":std::env::consts::OS,"connect_only":connect_only})
    }

    async fn new_join_start(h: &Harness, params: Value, yes: bool) -> Result<Value, Value> {
        use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
        match crate::new_computer_join::start(
            Some(h.context.clone()),
            Some(&Principal::Direct),
            &json!({"params":params}),
            |_| async move {
                if yes {
                    Ok(())
                } else {
                    Err(OperatorConfirmError::PresenceUnavailable)
                }
            },
        )
        .await
        {
            HandlerOutcome::Response(bytes) => Ok(serde_json::from_slice(&bytes).unwrap()),
            HandlerOutcome::ErrorWithDetail {
                code,
                detail,
                message,
            } => {
                assert_eq!(code, REFUSED, "{message}: {detail}");
                Err(detail)
            }
            _ => panic!("expected a public start result or refusal"),
        }
    }

    #[tokio::test]
    async fn new_computer_join_does_not_consume_a_waiting_sign_in() {
        use cortexkit_fed_client::enrollment::PushSealProvider;
        let machine = ed25519_hex(6);
        let h = harness("http://127.0.0.1:9", Some(machine.clone()));
        h.context
            .secrets
            .store()
            .record_machine_id(&subc_protocol::MachineId::parse(&"a0".repeat(16)).unwrap())
            .unwrap();
        let old = seed_pending(&h, &machine);
        let public = old.push_seal_pubkey_hex.unwrap();
        let started = new_join_start(&h, new_join_params(FLOW, &machine, false), true)
            .await
            .unwrap();
        assert_ne!(started["material"]["push_seal_pubkey_hex"], public);
        assert!(push(&h).find_staged(&public).unwrap().is_some());
        assert_eq!(
            h.context
                .enrollment_client()
                .saved_pending()
                .await
                .unwrap()
                .unwrap()
                .enrollment,
            old.enrollment
        );
    }

    #[tokio::test]
    async fn new_computer_join_rejects_another_account_and_can_connect_only() {
        use crate::new_computer_join::{ACCEPT, APPROVAL, CODE, MESSAGE};
        use cortexkit_add_computer::{
            Account, Approval, Approver, ApproverClass, ApprovingDevice, Entered, NotStoredReason,
            Receipt,
        };
        let machine = ed25519_hex(6);
        let h = harness("http://127.0.0.1:9", Some(machine.clone()));
        let store = h.context.secrets.store();
        store
            .record_machine_id(&subc_protocol::MachineId::parse(&"a0".repeat(16)).unwrap())
            .unwrap();
        let own = h.device.public();
        let peer = DeviceKeypair::generate().unwrap().public();
        let peer_ed = ed25519_hex(17);
        let other = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
        let pin = active().account_signing_key;
        let decision = Approval {
            approval_id: Approval::random_id(),
            account: Account {
                id: ACCOUNT.into(),
                key_id: pin.key_id.clone(),
                public_key: pin.ed25519_pubkey_hex.clone(),
            },
            approver: ApprovingDevice {
                device_key: peer.to_hex(),
                ed25519: peer_ed.clone(),
                name: "Laptop".into(),
                class: ApproverClass::Computer,
                machine_id: Some("12".repeat(16)),
            },
            computers: vec![],
            replaces: None,
            effective_after_ms: 0,
            proof: None,
        };
        for (request, connect_only) in [(ID, false), (FLOW, true)] {
            let first = new_join_start(&h, new_join_params(request, &machine, connect_only), true)
                .await
                .unwrap();
            let code = call(&h, CODE, json!({"request":request,"find":"1234"}))
                .await
                .unwrap();
            let m0 = URL_SAFE_NO_PAD
                .decode(first["m0"].as_str().unwrap())
                .unwrap();
            let (approver, m1) = Approver::begin(
                Entered::scanned(code["qr"].as_str().unwrap()).unwrap(),
                request,
                &m0,
            )
            .unwrap();
            let m2 = call(
                &h,
                MESSAGE,
                json!({"request":request,"m1":URL_SAFE_NO_PAD.encode(m1)}),
            )
            .await
            .unwrap();
            let (approver, about) = approver
                .read(&URL_SAFE_NO_PAD.decode(m2["m2"].as_str().unwrap()).unwrap())
                .unwrap();
            let mut decision = decision.clone();
            if connect_only {
                let member = about.member.unwrap();
                assert_eq!(member.account, other);
                assert_eq!(member.enrollment_id, ID);
                decision.account.id = other.into();
            } else {
                // A separate sign-in completed after N described itself as not yet in an account.
                h.context
                    .secrets
                    .publish_sign_in(enrollment_token(other, "current"), pin.clone())
                    .unwrap();
            }
            let (approver, m3) = approver.approve(&decision).unwrap();
            let m4 = call(
                &h,
                APPROVAL,
                json!({"request":request,"m3":URL_SAFE_NO_PAD.encode(m3)}),
            )
            .await
            .unwrap();
            let receipt = approver
                .read(&URL_SAFE_NO_PAD.decode(m4["m4"].as_str().unwrap()).unwrap())
                .unwrap();
            if connect_only {
                assert!(matches!(receipt, Receipt::Stored(_)));
                assert!(store.roster_entry(peer).unwrap().is_none());
                assert_eq!(
                    call(&h, ACCEPT, json!({"request":FLOW})).await.unwrap(),
                    json!({"accepted":true})
                );
                store
                    .computer_approvals_evaluate(
                        own,
                        fed_core::time::now_ms,
                        || Some(true),
                        |_| Some(()),
                        |_| {},
                        |_| {},
                    )
                    .unwrap();
                assert!(store
                    .roster_entry(peer)
                    .unwrap()
                    .unwrap()
                    .effective_verified());
            } else {
                assert!(matches!(
                    receipt,
                    Receipt::NotStored(NotStoredReason::AccountNotAccepted)
                ));
                assert!(store.computer_approvals_waiting().unwrap().is_empty());
                let refusal = new_join_start(&h, new_join_params(request, &machine, false), true)
                    .await
                    .unwrap_err();
                assert_eq!(refusal["reason"], "in_other_account");
                assert_eq!(refusal["account_id"], other);
                // This harness publishes a credential without the daemon's
                // vault backend that selects the current signed-list binding.
                store
                    .qr_select_vault_credential(true, fed_core::time::now_ms())
                    .unwrap();
                let binding = store.qr_account_binding().unwrap().unwrap();
                store
                    .rdv_apply_authoritative_registry_snapshot_retaining(
                        &[
                            (own, &[][..], None, None, false),
                            (peer, &[][..], None, None, false),
                        ],
                        1,
                        &[(peer, "macos")],
                        &[],
                        Some(&binding),
                        &[(peer, &peer_ed)],
                        Some(own),
                        Some(ID),
                        None,
                        &Default::default(),
                    )
                    .unwrap();
                assert_eq!(
                    store
                        .paired_computers(|_| true, Some(own))
                        .unwrap()
                        .own_enrollment_id
                        .as_deref(),
                    Some(ID)
                );
                let db = rusqlite::Connection::open(store.data_dir().join("store.db")).unwrap();
                db.execute("UPDATE rdv_registry_platform SET enrollment_id = ?1, capabilities = '[\"fed-serve\"]', supersession_generation = '0' WHERE peer_pubkey_hex = ?2", rusqlite::params![other, peer.to_hex()]).unwrap();
            }
        }
        let refusal = new_join_start(&h, new_join_params(ID, &machine, true), true)
            .await
            .unwrap_err();
        assert_eq!(refusal["reason"], "already_connected");
        assert_eq!(refusal["account_id"], other);
    }

    #[tokio::test]
    async fn new_computer_join_asks_nobody_where_no_fonso_ever_lived() {
        let machine = ed25519_hex(6);
        for (reply, asks) in [
            (json!({"result":{"ever":false}}), false),
            (json!({"result":{"ever":true}}), true),
            (json!({"result":{"ever":null}}), true),
            (json!({"error":{"code":"residence_history_unknown"}}), true),
        ] {
            let h = harness_with_vault(
                "http://127.0.0.1:9",
                MachineVault::EverHere(machine.clone(), reply.clone()),
                Arc::new(DeviceKeypair::generate().unwrap()),
            );
            h.context
                .secrets
                .store()
                .record_machine_id(&subc_protocol::MachineId::parse(&"a0".repeat(16)).unwrap())
                .unwrap();
            assert_eq!(
                call(&h, STATUS, json!({"with_new":true})).await.unwrap()["new_needs_confirm"],
                asks,
                "{reply}"
            );
            let started = new_join_start(&h, new_join_params(ID, &machine, false), false).await;
            match started {
                Ok(_) => assert!(!asks, "{reply}"),
                Err(refusal) => {
                    assert!(asks, "{reply}");
                    assert_eq!(refusal["reason"], "not_confirmed");
                }
            }
        }
    }

    #[tokio::test]
    async fn new_computer_join_exchange_keeps_no_trust_before_continue() {
        use crate::new_computer_join::{ACCEPT, APPROVAL, CODE, MESSAGE, STOP};
        use cortexkit_add_computer::{
            Account, Approval, Approver, ApproverClass, ApprovingDevice, Entered, PairedComputer,
            Receipt,
        };
        use fed_core::time::now_ms;

        let machine = ed25519_hex(6);
        let h = harness("http://127.0.0.1:9", Some(machine.clone()));
        let store = h.context.secrets.store();
        store
            .record_machine_id(&subc_protocol::MachineId::parse(&"a0".repeat(16)).unwrap())
            .unwrap();
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap(),
            json!({"state":"none"})
        );
        assert_eq!(
            call(&h, STATUS, json!({"with_new":true})).await.unwrap(),
            json!({"state":"none","new_needs_confirm":true})
        );
        let params = new_join_params(ID, &machine, false);
        let refusal = new_join_start(&h, params.clone(), false).await.unwrap_err();
        assert_eq!(refusal["reason"], "not_confirmed");
        assert_eq!(refusal["causes"][0]["code"], "add_computer_not_confirmed");
        let started = new_join_start(&h, params.clone(), true).await.unwrap();
        let other_params = new_join_params(FLOW, &machine, false);
        // The yes before the first code is enough for the next ones.
        assert_eq!(
            call(&h, STATUS, json!({"with_new":true})).await.unwrap()["new_needs_confirm"],
            false
        );
        let replaced = new_join_start(&h, other_params.clone(), false)
            .await
            .unwrap();
        assert!(call(&h, CODE, json!({"request":ID,"find":"1234"}))
            .await
            .is_err());

        let code = call(&h, CODE, json!({"request":FLOW,"find":"1234"}))
            .await
            .unwrap();
        let good = code["digits"].as_str().unwrap();
        let wrong = format!(
            "{}{}",
            &good[..11],
            if good.ends_with('0') { '1' } else { '0' }
        );
        let m0 = URL_SAFE_NO_PAD
            .decode(replaced["m0"].as_str().unwrap())
            .unwrap();
        let (_, wrong_message) =
            Approver::begin(Entered::typed(&wrong).unwrap(), FLOW, &m0).unwrap();
        assert_eq!(
            call(
                &h,
                MESSAGE,
                json!({"request":FLOW,"m1":URL_SAFE_NO_PAD.encode(wrong_message)})
            )
            .await
            .unwrap(),
            json!({"used_up":true})
        );
        assert!(call(&h, CODE, json!({"request":FLOW,"find":"1234"}))
            .await
            .is_err());
        let started_again = new_join_start(&h, params.clone(), false).await.unwrap();
        assert_ne!(started["m0"], started_again["m0"]);

        let approver_key = DeviceKeypair::generate().unwrap().public();
        let other_key = DeviceKeypair::generate().unwrap().public();
        let pin = active().account_signing_key;
        let decision = Approval {
            approval_id: Approval::random_id(),
            account: Account {
                id: ACCOUNT.into(),
                key_id: pin.key_id,
                public_key: pin.ed25519_pubkey_hex,
            },
            approver: ApprovingDevice {
                device_key: approver_key.to_hex(),
                ed25519: ed25519_hex(17),
                name: "Laptop".into(),
                class: ApproverClass::Computer,
                machine_id: Some("12".repeat(16)),
            },
            computers: vec![PairedComputer {
                device_key: other_key.to_hex(),
                machine_id: "13".repeat(16),
                name: "Server".into(),
            }],
            replaces: None,
            effective_after_ms: 600_000,
            proof: None,
        };
        for (request, first, fail) in [
            (ID, started_again.clone(), true),
            (FLOW, Value::Null, false),
        ] {
            let first = if first.is_null() {
                new_join_start(&h, other_params.clone(), true)
                    .await
                    .unwrap()
            } else {
                first
            };
            let code = call(&h, CODE, json!({"request":request,"find":"1234"}))
                .await
                .unwrap();
            let m0 = URL_SAFE_NO_PAD
                .decode(first["m0"].as_str().unwrap())
                .unwrap();
            let (phone, m1) = Approver::begin(
                Entered::scanned(code["qr"].as_str().unwrap()).unwrap(),
                request,
                &m0,
            )
            .unwrap();
            let m2 = call(
                &h,
                MESSAGE,
                json!({"request":request,"m1":URL_SAFE_NO_PAD.encode(m1)}),
            )
            .await
            .unwrap();
            let (phone, about) = phone
                .read(&URL_SAFE_NO_PAD.decode(m2["m2"].as_str().unwrap()).unwrap())
                .unwrap();
            assert_eq!(about.name, "Studio computer");
            assert_eq!(about.machine_key, machine);
            assert_eq!(about.member, None);
            let (phone, m3) = phone.approve(&decision).unwrap();
            let db = rusqlite::Connection::open(store.data_dir().join("store.db")).unwrap();
            if fail {
                db.execute_batch("CREATE TRIGGER refuse_second_approval BEFORE INSERT ON computer_approvals
                    WHEN EXISTS (SELECT 1 FROM computer_approvals) BEGIN SELECT RAISE(ABORT, 'no room'); END;").unwrap();
            }
            let result = call(
                &h,
                APPROVAL,
                json!({"request":request,"m3":URL_SAFE_NO_PAD.encode(m3)}),
            )
            .await
            .unwrap();
            let receipt = phone
                .read(
                    &URL_SAFE_NO_PAD
                        .decode(result["m4"].as_str().unwrap())
                        .unwrap(),
                )
                .unwrap();
            if fail {
                assert!(matches!(
                    receipt,
                    Receipt::NotStored(cortexkit_add_computer::NotStoredReason::Storage)
                ));
                assert!(store.computer_approvals_waiting().unwrap().is_empty());
                db.execute_batch("DROP TRIGGER refuse_second_approval")
                    .unwrap();
            } else {
                assert!(matches!(receipt, Receipt::Stored(_)));
                assert_eq!(result["account"], ACCOUNT);
                assert_eq!(
                    result["works_with"],
                    json!([
                        {"name":"Laptop","fingerprint":approver_key.fingerprint(),"connected":false},
                        {"name":"Server","fingerprint":other_key.fingerprint(),"connected":false},
                    ])
                );
                assert_eq!(result["by_fingerprint"], approver_key.fingerprint());
                assert!(result["waits_until_ms"].as_u64().unwrap() > now_ms());
            }
        }
        assert_eq!(
            new_join_start(&h, params.clone(), true).await.unwrap_err()["reason"],
            "already_waiting"
        );
        assert_eq!(
            call(&h, STOP, json!({"request":FLOW})).await.unwrap(),
            json!({})
        );
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap(),
            json!({"state":"none"})
        );
        let status = call(&h, STATUS, json!({"with_new":true})).await.unwrap();
        assert_eq!(status["accepted"], false);
        assert_eq!(
            status["works_with"],
            json!([
                {"name":"Laptop","fingerprint":approver_key.fingerprint(),"connected":false},
                {"name":"Server","fingerprint":other_key.fingerprint(),"connected":false},
            ])
        );
        assert!(store.roster_entry(approver_key).unwrap().is_none());
        for _ in 0..2 {
            assert_eq!(
                call(&h, ACCEPT, json!({"request":FLOW})).await.unwrap(),
                json!({"accepted":true})
            );
        }
        assert!(store.roster_entry(other_key).unwrap().is_none());
        use cortexkit_fed_client::enrollment::EnrollmentStore;
        let mut pending = seed_pending(&h, &machine);
        pending.enrollment.enrollment_id = FLOW.into();
        pending.add_computer_pin = Some(active().account_signing_key);
        h.context
            .secrets
            .write_pending(&serde_json::to_vec(&pending).unwrap())
            .unwrap();
        assert_eq!(
            call(&h, STOP, json!({"request":FLOW,"ended":true}))
                .await
                .unwrap(),
            json!({})
        );
        assert_eq!(
            call(&h, ACCEPT, json!({"request":FLOW}))
                .await
                .unwrap_err()
                .1["detail"]["reason"],
            "over"
        );
        let status = call(&h, STATUS, json!({})).await.unwrap_err();
        assert_eq!(status.0, REFUSED);
        assert_eq!(status.1["detail"]["reason"], "ended");
        assert!(h.context.secrets.read_pending().unwrap().is_none());
        // The saved approval ended that yes.
        let refusal = new_join_start(&h, params.clone(), false).await.unwrap_err();
        assert_eq!(refusal["reason"], "not_confirmed");
        assert!(new_join_start(&h, params.clone(), true).await.is_ok());
        for _ in 0..10 {
            let _ = store.new_computer_count_guess(now_ms()).unwrap();
        }
        let refusal = new_join_start(&h, params, true).await.unwrap_err();
        assert_eq!(refusal["reason"], "too_many_codes");
        assert!(refusal["retry_after_s"].as_u64().unwrap() > 0);
    }

    #[tokio::test]
    async fn a_computer_pair_joins_through_material_proofs_adopt_and_status() {
        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let pending = status(&pair_view(&device, &machine, "pending"));
        let server = Server::new(vec![
            Step::get(&path(""), pending.clone()),
            Step::get(&path(""), pending.clone()),
            Step::get(&path(""), pending),
        ]);
        let h = harness_with_device(&server.url, Some(machine.clone()), device);

        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        assert_eq!(material["x25519_pubkey_hex"], h.device.public().to_hex());
        assert_eq!(material["capabilities"], json!(["fed-serve"]));
        assert_eq!(material["rendezvous_url"], server.url.trim_end_matches('/'));
        // A retry before the registration offers the same material.
        assert_eq!(
            call(&h, MATERIAL, material_params()).await.unwrap(),
            material
        );

        // Proofs sign only beside this computer's own machine key, and only over the
        // material staged above.
        let request = proofs_request(&material, &machine, "Studio computer");
        let other_machine = proofs_request(&material, &ed25519_hex(9), "Studio computer");
        assert_eq!(
            call(&h, PROOFS, other_machine).await.unwrap_err().1["detail"],
            json!({"reason": "mismatch"})
        );
        assert_eq!(
            call(&h, PROOFS, json!({})).await.unwrap_err().1["detail"],
            json!({"reason": "invalid_request"})
        );
        let mut other_name = request.clone();
        other_name["name"] = json!("Another name");
        assert_eq!(call(&h, PROOFS, other_name).await.unwrap_err().0, REFUSED);
        let proofs = call(&h, PROOFS, request.clone()).await.unwrap();
        let s = |key: &str| request[key].as_str().unwrap();
        let line = PairProof {
            account: s("account").parse().unwrap(),
            flow_id: s("flow_id").parse().unwrap(),
            challenge: Challenge {
                id: s("challenge_id").parse().unwrap(),
                nonce: s("nonce").parse().unwrap(),
                expires_at_ms: s("expires_at_ms").parse().unwrap(),
            },
            server_eph_x25519: s("server_eph_x25519_pubkey").parse().unwrap(),
            fingerprint: PairApprovalFingerprint::new(
                machine.parse().unwrap(),
                h.device.public().to_hex().parse().unwrap(),
                material["ed25519_pubkey_hex"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap(),
            )
            .unwrap(),
            metadata_sha256: s("metadata_sha256").parse().unwrap(),
        }
        .build(PairProofTag::DeviceEd25519);
        let public: [u8; 32] = hex::decode(material["ed25519_pubkey_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let signature: [u8; 64] = hex::decode(proofs["device_ed25519_sig_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        VerifyingKey::from_bytes(&public)
            .unwrap()
            .verify_strict(line.as_bytes(), &Signature::from_bytes(&signature))
            .unwrap();
        assert_eq!(
            proofs["device_x25519_proof_hex"].as_str().unwrap().len(),
            64
        );

        // Adopt accepts only the join those proofs were made for.
        let pending = pair_view(&h.device, &machine, "pending");
        let adopt = |challenge: &str| json!({"status":"pending","enrollment":pending,"device_enrollment_token":"enrollment-secret","challenge_id":challenge});
        assert_eq!(
            call(&h, ADOPT, adopt(ID)).await.unwrap_err().0,
            REFUSED,
            "another challenge's registration"
        );
        let mut other_account = adopt(CHALLENGE);
        other_account["enrollment"]["account"] = json!("01ARZ3NDEKTSV4RRFFQ69G5FB1");
        assert!(call(&h, ADOPT, other_account).await.is_err());
        assert_eq!(
            call(&h, ADOPT, adopt(CHALLENGE)).await.unwrap(),
            json!({"enrollment_id": ID, "already_saved": false})
        );
        assert_eq!(
            call(&h, ADOPT, adopt(CHALLENGE)).await.unwrap(),
            json!({"enrollment_id": ID, "already_saved": true})
        );
        // While that join waits, no second one can start. The service was asked once more.
        let (code, refusal) = call(&h, MATERIAL, material_params()).await.unwrap_err();
        assert_eq!(code, REFUSED);
        assert_eq!(
            refusal["detail"],
            json!({"reason": "already_waiting", "enrollment_id": ID})
        );
        assert_eq!(server.finish(), 3);
    }

    #[tokio::test]
    async fn status_collects_an_adopted_pair_once_approved() {
        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let ready = {
            let mut v = pair_view(&device, &machine, "active");
            v.state_version = "2".into();
            // A pair reports access ready only once the account machine half is in too,
            // which `ck account` collects separately; this half must not wait for it.
            v.access_ready = false;
            v
        };
        let challenge = p_challenge(&ready, "collect");
        let mut credential = active();
        credential.device_token = format!(
            "{}.seal",
            URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "account_id": ACCOUNT,
                    "x25519_pubkey_hex": device.public().to_hex(),
                    "token_id": "installed",
                }))
                .unwrap()
            ),
        );
        let server = Server::new(vec![
            Step::get(&path(""), status(&pair_view(&device, &machine, "pending"))),
            Step::get(&path(""), status(&pair_view(&device, &machine, "pending"))),
            Step::get(&path(""), status(&ready)),
            Step::post(&path("/proof/challenge"), &challenge),
            Step::post(&path("/collect"), EnrollmentSuccess::Active(credential)).check(
                signature_check(&device, &challenge.transcript, "ed25519_sig_hex"),
            ),
        ]);
        let dir = Dir::new();
        let source = dir.source_with(device.clone());
        let context = Arc::new(
            crate::secret_ops::Context::new(
                source.clone(),
                dir.0.join("device.key"),
                &server.url,
                true,
                dir.0.join("store.db"),
                Arc::new(crate::rdv_renew::production(source, &server.url)),
            )
            .unwrap()
            .with_modules(Arc::new(MachineVault::Key(Some(machine.clone())))),
        );
        let h = Harness {
            _dir: dir,
            device,
            context,
        };
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap(),
            json!({"state":"none"})
        );
        assert_eq!(
            call(&h, STATUS, json!({"with_waiting_date": true}))
                .await
                .unwrap(),
            json!({"state":"none"})
        );
        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        call(
            &h,
            PROOFS,
            proofs_request(&material, &machine, "Studio computer"),
        )
        .await
        .unwrap();
        call(
            &h,
            ADOPT,
            json!({"status":"pending","enrollment":pair_view(&h.device, &machine, "pending"),"device_enrollment_token":"enrollment-secret","challenge_id":CHALLENGE}),
        )
        .await
        .unwrap();
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap(),
            json!({"state":"pending","enrollment_id":ID})
        );
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(90)).await;
        tokio::time::resume();
        assert_eq!(
            call(&h, STATUS, json!({"with_waiting_date": true}))
                .await
                .unwrap(),
            json!({"state":"active","enrollment_id":ID,"account":ACCOUNT})
        );
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap(),
            json!({"state":"active","enrollment_id":ID,"account":ACCOUNT})
        );
        assert_eq!(server.finish(), 5);
    }

    #[tokio::test]
    async fn material_refuses_before_sign_in_when_the_vault_has_no_machine_key() {
        let h = harness("http://127.0.0.1:9", None);
        let (code, refusal) = call(&h, MATERIAL, material_params()).await.unwrap_err();
        assert_eq!(code, REFUSED);
        assert!(refusal["message"].as_str().unwrap().contains("ck account"));
        // Nothing was staged.
        assert_eq!(call(&h, PROOFS, proofs_request(&json!({
            "platform": std::env::consts::OS, "push_seal_pubkey_hex": "11".repeat(32),
            "x25519_pubkey_hex": h.device.public().to_hex(),
            "ed25519_pubkey_hex": h.device.require_cloud_signing_key().unwrap().public_key_hex(),
        }), &ed25519_hex(6), "Studio computer")).await.unwrap_err().0, REFUSED);

        const PRIVATE_CODE: &str = "synthetic_private_credential_code_823174";
        const PRIVATE_MESSAGE: &str = "synthetic private vault message 823174";
        for (error, safe_code) in [
            (
                json!({"code": PRIVATE_CODE, "message": PRIVATE_MESSAGE, "class": PRIVATE_MESSAGE}),
                "other",
            ),
            (
                json!({"code": PRIVATE_CODE, "class": "unauthorized"}),
                "unauthorized",
            ),
        ] {
            let h = harness_with_vault(
                "http://127.0.0.1:9",
                MachineVault::Refusal(error),
                Arc::new(DeviceKeypair::generate().unwrap()),
            );
            let log = fed_base::test_log::CapturedLog::up_to(tracing::Level::DEBUG);
            let _capture = log.start();
            let (code, refusal) = call(&h, MATERIAL, material_params()).await.unwrap_err();
            assert_eq!(code, "fed_target_unavailable");
            assert_eq!(
                refusal["message"],
                format!("credential.status refused {MACHINE_KEY_ID}: {PRIVATE_CODE}")
            );
            let text = log.text();
            assert!(
                text.contains("operation_code=callosum.join_material step_code=machine_key_read"),
                "{text}"
            );
            assert!(text.contains(&format!(
                "module_code=claustrum operation_code=credential.status error_variant_code=refused code={safe_code} elapsed_ms="
            )), "{text}");
            for private in [PRIVATE_CODE, PRIVATE_MESSAGE, MACHINE_KEY_ID] {
                assert!(!text.contains(private), "{text}");
            }
        }
    }

    #[tokio::test]
    async fn join_status_does_not_report_a_replaced_sign_in_as_active() {
        let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
        let source = &h.context.secrets;
        let pin = active().account_signing_key;
        let token = |account: &str, id: &str| {
            format!(
                "{}.seal",
                URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&json!({"account_id": account, "token_id": id,
                "x25519_pubkey_hex": h.device.public().to_hex()}))
                    .unwrap()
                )
            )
        };
        let original = token(ACCOUNT, "first");
        source
            .publish_sign_in(original.clone(), pin.clone())
            .unwrap();
        source
            .store()
            .set_enrollment_field(
                "pair_join_result",
                &json!({
                    "state":"active", "enrollment_id":ID, "account":ACCOUNT
                }),
            )
            .unwrap();
        assert!(source
            .renew_token(&original, token(ACCOUNT, "renewed"))
            .unwrap());
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap()["state"],
            "active"
        );

        let replacement = token(ID, "separate-sign-in");
        call(
            &h,
            crate::secret_ops::LOGIN,
            json!({"device_token":replacement,"account_signing_key":pin}),
        )
        .await
        .unwrap();
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap(),
            json!({"state":"none"})
        );
    }

    /// The second registration challenge `ck account` may ask for after a lost reply.
    const RETRY_CHALLENGE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB2";

    /// The approved enrollment's reply for this computer.
    fn collected(device: &DeviceKeypair) -> Value {
        let claims = json!({
            "account_id": ACCOUNT, "x25519_pubkey_hex": device.public().to_hex(),
            "token_id": "installed",
        });
        let mut credential = active();
        credential.device_token = format!("{}.seal", URL_SAFE_NO_PAD.encode(claims.to_string()));
        serde_json::to_value(EnrollmentSuccess::Active(credential)).unwrap()
    }

    /// One round for an approved enrollment. Only collecting asks for the certificate.
    fn collect_round(ready: &EnrollmentView, asks: bool, reply: Value) -> Vec<Step> {
        let challenge = p_challenge(ready, "collect");
        vec![
            Step::get(&path(""), status(ready)).check(|request| {
                assert!(!request.asks_for_certificate);
            }),
            Step::post(&path("/proof/challenge"), &challenge).check(|request| {
                assert!(!request.asks_for_certificate);
            }),
            Step::post(&path("/collect"), reply).check(move |request| {
                assert_eq!(request.asks_for_certificate, asks);
            }),
        ]
    }

    /// `callosum.enroll` and `callosum.join_status` refuse a reply without a proven
    /// account key, save nothing of it, and take the proven one at the next call.
    #[tokio::test]
    async fn an_unproven_account_key_is_refused_and_the_next_try_can_succeed() {
        use crate::signing_keys::tests::{certify, SampleKeys};
        use cortexkit_fed_client::enrollment::EnrollmentStore;

        let machine = ed25519_hex(6);
        for pair in [true, false] {
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let make_view = if pair {
                |device: &DeviceKeypair, machine: &str, state: &str| {
                    pair_view(device, machine, state)
                }
            } else {
                |device: &DeviceKeypair, _: &str, state: &str| view(device, state)
            };
            let ready = make_view(&device, &machine, "active");
            let mut proven = collected(&device);
            certify(&mut proven, ACCOUNT);
            let mut steps = collect_round(&ready, true, collected(&device));
            steps.extend(collect_round(&ready, true, proven));
            let server = Server::new(steps);
            let mut h = harness_with_device(&server.url, Some(machine.clone()), device);
            Arc::get_mut(&mut h.context).unwrap().signing_keys = Some(Arc::new(SampleKeys));
            let mut pending = seed_pending(&h, &machine);
            pending.enrollment = make_view(&h.device, &machine, "pending");
            let saved = serde_json::to_vec(&pending).unwrap();
            h.context.secrets.write_pending(&saved).unwrap();

            let (operation, params, code, detail, done) = if pair {
                (
                    STATUS,
                    json!({}),
                    REFUSED,
                    json!({"reason": "account_key_unproven", "enrollment_id": ID}),
                    json!({"state": "active", "enrollment_id": ID, "account": ACCOUNT}),
                )
            } else {
                (
                    crate::secret_ops::ENROLL,
                    json!({"resume": true}),
                    "fed_operation_failed",
                    json!({"reason": "account_key_unproven"}),
                    json!({"state": "active"}),
                )
            };
            let refusal = call(&h, operation, params.clone()).await.unwrap_err();
            let message = "This device couldn't check that the answer really came from CortexKit. \
                           Nothing was saved. If you're in a company network, try again from \
                           another one.";
            assert_eq!(
                refusal,
                (code.into(), json!({"message": message, "detail": detail}))
            );
            let secrets = &h.context.secrets;
            assert_eq!(secrets.read_pending().unwrap(), Some(saved));
            assert!(secrets.read_transition().unwrap().is_none());
            assert!(secrets
                .optional_authentication_credential()
                .unwrap()
                .is_none());

            assert_eq!(call(&h, operation, params).await.unwrap(), done);
            assert!(secrets.read_pending().unwrap().is_none());
            assert_eq!(
                secrets.credential().unwrap().account_signing_key,
                active().account_signing_key
            );
            assert_eq!(server.finish(), 6);
        }
    }

    #[tokio::test]
    async fn without_a_root_key_a_join_asks_for_no_certificate() {
        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let ready = pair_view(&device, &machine, "active");
        let server = Server::new(collect_round(&ready, false, collected(&device)));
        let h = harness_with_device(&server.url, Some(machine.clone()), device);
        seed_pending(&h, &machine);
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap()["state"],
            "active"
        );
        assert_eq!(server.finish(), 3);
    }

    fn adopt_params(h: &Harness, machine: &str, challenge: &str) -> Value {
        json!({"status":"pending","enrollment":pair_view(&h.device, machine, "pending"),
            "device_enrollment_token":"enrollment-secret","challenge_id":challenge})
    }

    fn push(h: &Harness) -> crate::secret_source::PushSealVault {
        crate::secret_source::PushSealVault {
            secrets: h.context.secrets.clone(),
            device_key_path: h.context.device_key_path.clone(),
        }
    }

    fn seed_pending(h: &Harness, machine: &str) -> PendingEnrollment {
        seed_enrollment(h, pair_view(&h.device, machine, "pending"))
    }

    /// An enrollment as `ck callosum enroll` starts it.
    fn seed_ordinary(h: &Harness) -> PendingEnrollment {
        seed_enrollment(h, view(&h.device, "pending"))
    }

    fn seed_enrollment(h: &Harness, enrollment: EnrollmentView) -> PendingEnrollment {
        use cortexkit_fed_client::enrollment::{EnrollmentStore, PushSealProvider};

        let pending = PendingEnrollment {
            enrollment,
            enrollment_token: "enrollment-secret".into(),
            enrollment_token_issued_at_ms: None,
            control_url: h.context.control_url.clone(),
            push_seal_pubkey_hex: Some(push(h).stage().unwrap().to_hex()),
            join: false,
            add_computer_pin: None,
        };
        h.context
            .secrets
            .write_pending(&serde_json::to_vec(&pending).unwrap())
            .unwrap();
        pending
    }

    #[tokio::test]
    async fn join_recovers_the_active_result_with_its_credential() {
        use cortexkit_fed_client::enrollment::EnrollmentStore;

        let machine = ed25519_hex(6);
        for recover_before_status in [false, true] {
            let h = harness("http://127.0.0.1:9", Some(machine.clone()));
            let pending = seed_pending(&h, &machine);
            let source = &h.context.secrets;
            let token = format!(
                "{}.seal",
                URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&json!({"account_id": ACCOUNT,
                        "x25519_pubkey_hex": h.device.public().to_hex()}))
                    .unwrap()
                )
            );
            source
                .write_transition(
                    &serde_json::to_vec(&json!({
                        "credential": {"device_token": token,
                            "account_signing_key": active().account_signing_key},
                        "pending_enrollment_id": ID,
                        "push_seal_pubkey_hex": pending.push_seal_pubkey_hex,
                        "previous_push_seal_pubkey_hex": null,
                    }))
                    .unwrap(),
                )
                .unwrap();
            if recover_before_status {
                crate::cli::enrollment::client(source.clone(), &h.context.device_key_path)
                    .recover()
                    .await
                    .unwrap();
            }
            assert_eq!(
                call(&h, STATUS, json!({})).await.unwrap(),
                json!({"state":"active","enrollment_id": ID,"account": ACCOUNT})
            );
            assert_eq!(source.token().as_deref(), Ok(token.as_str()));
            assert!(source.read_pending().unwrap().is_none());
            assert!(source.read_transition().unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn join_recovers_an_interrupted_terminal_cleanup() {
        use cortexkit_fed_client::enrollment::{EnrollmentStore, PushSealProvider};

        let machine = ed25519_hex(6);
        let h = harness("http://127.0.0.1:9", Some(machine.clone()));
        let pending = seed_pending(&h, &machine);
        let source = &h.context.secrets;
        source
            .store()
            .set_enrollment_field(
                "pair_join_result",
                &json!({
                    "state":"ended", "enrollment_id":ID, "account":ACCOUNT, "reason":"cancelled"
                }),
            )
            .unwrap();
        let (code, refusal) = call(&h, STATUS, json!({})).await.unwrap_err();
        assert_eq!(code, REFUSED);
        assert_eq!(refusal["detail"]["enrollment_id"], ID);
        assert!(source.read_pending().unwrap().is_none());
        assert!(push(&h)
            .find_staged(pending.push_seal_pubkey_hex.as_deref().unwrap())
            .unwrap()
            .is_none());
    }

    /// The join owns the next sign-in: an ordinary login or enroll meanwhile would be
    /// replaced when the join installs, or would replace it.
    #[tokio::test]
    async fn an_ordinary_sign_in_waits_until_the_join_ends() {
        let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
        call(&h, MATERIAL, material_params()).await.unwrap();
        for operation in [crate::secret_ops::LOGIN, crate::secret_ops::ENROLL] {
            let (code, refusal) = call(&h, operation, json!({})).await.unwrap_err();
            assert_eq!(code, "fed_operation_failed", "{operation}");
            assert!(
                refusal["message"]
                    .as_str()
                    .unwrap()
                    .contains("computer join"),
                "{operation}: {refusal}"
            );
        }
        call(&h, CANCEL, json!({})).await.unwrap();
        // Stopped, so the login reaches its own parameter check.
        let (_, refusal) = call(&h, crate::secret_ops::LOGIN, json!({}))
            .await
            .unwrap_err();
        assert!(!refusal["message"]
            .as_str()
            .unwrap()
            .contains("computer join"));
    }

    #[tokio::test]
    async fn ordinary_withdraw_records_the_pair_as_ended() {
        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let view = pair_view(&device, &machine, "pending");
        let server = Server::new(vec![
            Step::get(&path(""), status(&view)),
            Step::post(&path("/proof/challenge"), p_challenge(&view, "withdraw")),
            Step::post(
                &path("/cancel"),
                json!({"enrollment": pair_view(&device, &machine, "cancelled")}),
            ),
        ]);
        let h = harness_with_device(&server.url, Some(machine.clone()), device);
        seed_pending(&h, &machine);
        assert_eq!(
            call(&h, crate::secret_ops::WITHDRAW, json!({}))
                .await
                .unwrap(),
            json!({"state":"withdrawn"})
        );
        let (code, refusal) = call(&h, STATUS, json!({})).await.unwrap_err();
        assert_eq!(code, REFUSED);
        assert_eq!(refusal["detail"]["enrollment_id"], ID);
        assert_eq!(server.finish(), 3);
    }

    /// A join stopped before adopt leaves no staged key, no submission mark and no attempt.
    #[tokio::test]
    async fn cancel_before_adopt_discards_the_staged_key() {
        use cortexkit_fed_client::enrollment::{EnrollmentStore, PushSealProvider};

        let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
        let first = call(&h, MATERIAL, material_params()).await.unwrap();
        let key = first["push_seal_pubkey_hex"].as_str().unwrap().to_owned();
        assert!(push(&h).find_staged(&key).unwrap().is_some());
        assert_eq!(
            call(&h, CANCEL, json!({})).await.unwrap(),
            json!({"cancelled": true})
        );
        assert!(push(&h).find_staged(&key).unwrap().is_none());
        assert!(!h
            .context
            .secrets
            .uncertain_enrollment_keys()
            .unwrap()
            .contains(&key));
        assert_eq!(
            call(&h, CANCEL, json!({})).await.unwrap(),
            json!({"cancelled": false})
        );
        let second = call(&h, MATERIAL, material_params()).await.unwrap();
        assert_ne!(
            second["push_seal_pubkey_hex"],
            first["push_seal_pubkey_hex"]
        );
    }

    /// A registration whose reply was lost may be the one the service kept, so it stays
    /// adoptable after proofs for a retry challenge.
    #[tokio::test]
    async fn an_earlier_signed_registration_stays_adoptable() {
        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let server = Server::new(vec![Step::get(
            &path(""),
            status(&pair_view(&device, &machine, "pending")),
        )]);
        let h = harness_with_device(&server.url, Some(machine.clone()), device);
        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        call(
            &h,
            PROOFS,
            proofs_request(&material, &machine, "Studio computer"),
        )
        .await
        .unwrap();
        let mut retry = proofs_request(&material, &machine, "Studio computer");
        retry["challenge_id"] = json!(RETRY_CHALLENGE);
        call(&h, PROOFS, retry).await.unwrap();
        assert_eq!(
            call(&h, ADOPT, adopt_params(&h, &machine, CHALLENGE))
                .await
                .unwrap(),
            json!({"enrollment_id": ID, "already_saved": false})
        );
        assert_eq!(server.finish(), 1);
    }

    #[tokio::test]
    async fn join_material_reclaims_unowned_seals_and_missing_reservations() {
        use cortexkit_fed_client::enrollment::{EnrollmentStore, PushSealProvider};

        let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
        let source = &h.context.secrets;
        let push = push(&h);
        let stale = call(&h, MATERIAL, material_params()).await.unwrap();
        let stale = stale["push_seal_pubkey_hex"].as_str().unwrap();
        push.discard_staged(stale).unwrap();
        let orphan = push.stage().unwrap().to_hex();
        let unrelated = push.stage().unwrap().to_hex();
        source
            .mark_challenged_enrollment_submission(&unrelated, CHALLENGE)
            .unwrap();

        let current = call(&h, MATERIAL, material_params()).await.unwrap();
        assert!(push.find_staged(&orphan).unwrap().is_none());
        assert!(push.find_staged(&unrelated).unwrap().is_some());
        let reserved = source.uncertain_enrollment_keys().unwrap();
        assert!(!reserved.iter().any(|key| key == stale));
        assert!(reserved
            .iter()
            .any(|key| key == current["push_seal_pubkey_hex"].as_str().unwrap()));
    }

    /// Adopt takes only the name the proofs signed for.
    #[tokio::test]
    async fn adopt_refuses_a_registration_under_another_name() {
        let machine = ed25519_hex(6);
        let h = harness("http://127.0.0.1:9", Some(machine.clone()));
        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        call(
            &h,
            PROOFS,
            proofs_request(&material, &machine, "Studio computer"),
        )
        .await
        .unwrap();
        let mut renamed = adopt_params(&h, &machine, CHALLENGE);
        renamed["enrollment"]["device_name"] = json!("Another name");
        assert_eq!(call(&h, ADOPT, renamed).await.unwrap_err().0, REFUSED);
    }

    #[tokio::test]
    async fn join_adoption_checks_bearer_scope_before_taking_custody() {
        use cortexkit_fed_client::enrollment::EnrollmentStore;

        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let refused = || {
            Step::get(&path(""), json!({}))
                .bearer(Some("other-enrollment"))
                .refusal(404, "enrollment_not_found")
        };
        let server = Server::new(vec![
            refused(),
            Step::get(&path(""), status(&pair_view(&device, &machine, "pending"))),
            refused(),
        ]);
        let h = harness_with_device(&server.url, Some(machine.clone()), device);
        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        call(
            &h,
            PROOFS,
            proofs_request(&material, &machine, "Studio computer"),
        )
        .await
        .unwrap();
        let mut wrong = adopt_params(&h, &machine, CHALLENGE);
        wrong["device_enrollment_token"] = json!("other-enrollment");
        assert_eq!(call(&h, ADOPT, wrong.clone()).await.unwrap_err().0, REFUSED);
        assert!(h.context.secrets.read_pending().unwrap().is_none());
        assert_eq!(
            call(&h, MATERIAL, material_params()).await.unwrap(),
            material
        );
        call(&h, ADOPT, adopt_params(&h, &machine, CHALLENGE))
            .await
            .unwrap();
        let saved = h.context.secrets.read_pending().unwrap().unwrap();
        assert_eq!(call(&h, ADOPT, wrong).await.unwrap_err().0, REFUSED);
        assert_eq!(h.context.secrets.read_pending().unwrap().unwrap(), saved);
        assert_eq!(server.finish(), 3);
    }

    /// A machine key id that isn't the one material was staged for is refused.
    #[tokio::test]
    async fn proofs_refuse_another_machine_key_id() {
        let machine = ed25519_hex(6);
        let h = harness("http://127.0.0.1:9", Some(machine.clone()));
        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        let mut request = proofs_request(&material, &machine, "Studio computer");
        request["machine_key_id"] = json!("signing:ck-account-machine:2");
        assert_eq!(call(&h, PROOFS, request).await.unwrap_err().0, REFUSED);
        let bad = json!({ "machine_key_id": "signing:ck-account-machine:01" });
        assert_eq!(call(&h, MATERIAL, bad).await.unwrap_err().0, REFUSED);
    }

    /// A cloud that doesn't answer is unavailable (try again), never pending.
    #[tokio::test]
    async fn status_reports_an_unanswered_cloud_as_unavailable() {
        let machine = ed25519_hex(6);
        let h = harness("http://127.0.0.1:9", Some(machine.clone()));
        seed_pending(&h, &machine);
        for params in [json!({}), json!({"with_waiting_date": true})] {
            assert_eq!(
                call(&h, STATUS, params).await.unwrap_err().0,
                "fed_target_unavailable"
            );
        }
    }

    /// A join that was cancelled on another device is still saved here until somebody asks. It
    /// must not refuse the next one, but only the service can say that it's over.
    #[tokio::test]
    async fn a_join_that_was_cancelled_elsewhere_does_not_stop_the_next_one() {
        use cortexkit_fed_client::enrollment::PushSealProvider;

        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let answer = |state: &str| status(&pair_view(&device, &machine, state));
        let server = Server::new(vec![
            Step::get(&path(""), answer("pending")),
            Step::get(&path(""), answer("pending")),
            Step::get(&path(""), answer("cancelled")),
        ]);
        let h = harness_with_device(&server.url, Some(machine.clone()), device.clone());
        let staged = |material: &Value| {
            material["push_seal_pubkey_hex"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        let old = staged(&material);
        call(
            &h,
            PROOFS,
            proofs_request(&material, &machine, "Studio computer"),
        )
        .await
        .unwrap();
        call(&h, ADOPT, adopt_params(&h, &machine, CHALLENGE))
            .await
            .unwrap();
        // This poll sets the delay to the next one, which a new join doesn't wait for.
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap()["state"],
            "pending"
        );
        let new = staged(&call(&h, MATERIAL, material_params()).await.unwrap());
        assert_ne!(new, old);
        assert!(push(&h).find_staged(&old).unwrap().is_none());
        assert!(push(&h).find_staged(&new).unwrap().is_some());
        assert_eq!(server.finish(), 3);

        let h = harness("http://127.0.0.1:9", Some(machine.clone()));
        seed_pending(&h, &machine);
        let (code, _) = call(&h, MATERIAL, material_params()).await.unwrap_err();
        assert_eq!(code, "fed_target_unavailable");
    }

    /// The same for an ordinary enrollment. One that still waits names the command that ends it.
    #[tokio::test]
    async fn an_ordinary_enrollment_that_was_cancelled_elsewhere_does_not_stop_a_join() {
        let machine = ed25519_hex(6);
        for state in ["cancelled", "pending"] {
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let server = Server::new(vec![Step::get(&path(""), status(&view(&device, state)))]);
            let h = harness_with_device(&server.url, Some(machine.clone()), device);
            seed_ordinary(&h);
            let reply = call(&h, MATERIAL, material_params()).await;
            if state == "cancelled" {
                reply.unwrap();
            } else {
                let (code, refusal) = reply.unwrap_err();
                assert_eq!(code, REFUSED);
                assert_eq!(
                    refusal["detail"],
                    json!({"reason": "already_waiting", "enrollment_id": ID})
                );
                let message = refusal["message"].as_str().unwrap();
                assert!(message.contains("ck callosum withdraw"), "{message}");
            }
            assert_eq!(server.finish(), 1);
        }
        let h = harness("http://127.0.0.1:9", Some(machine));
        seed_ordinary(&h);
        let (code, _) = call(&h, MATERIAL, material_params()).await.unwrap_err();
        assert_eq!(code, "fed_target_unavailable");
    }

    #[tokio::test]
    async fn join_status_respects_the_cloud_retry_floor() {
        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        for (status_code, refusal) in [(429, "rate_limited"), (503, "activation_pending")] {
            let server = Server::new(vec![
                Step::get(&path(""), json!({}))
                    .refusal(status_code, refusal)
                    .retry(600),
                Step::get(
                    &path(""),
                    status(&pair_view(&device, &machine, "cancelled")),
                ),
            ]);
            let h = harness_with_device(&server.url, Some(machine.clone()), device.clone());
            seed_pending(&h, &machine);
            for _ in 0..2 {
                assert_eq!(
                    call(&h, STATUS, json!({"with_waiting_date": true}))
                        .await
                        .unwrap(),
                    json!({"state":"pending", "enrollment_id": ID, "activate_after_ms": "172801000"})
                );
            }
            assert_eq!(
                call(&h, STATUS, json!({})).await.unwrap(),
                json!({"state":"pending", "enrollment_id": ID})
            );
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(600)).await;
            tokio::time::resume();
            assert_eq!(call(&h, STATUS, json!({})).await.unwrap_err().0, REFUSED);
            assert_eq!(server.finish(), 2);
        }
    }

    #[tokio::test]
    async fn join_status_waiting_date_samples_follow_the_latest_view() {
        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let pending = pair_view(&device, &machine, "pending");
        let revised = |date: &str| {
            let mut revised = pending.clone();
            // A date can change without a state transition or a version bump.
            revised.activate_after_ms = date.into();
            status(&revised)
        };
        let mut missing = status(&pending);
        missing["enrollment"]
            .as_object_mut()
            .unwrap()
            .remove("activate_after_ms");
        let server = Server::new(vec![
            Step::get(&path(""), status(&pending)),
            Step::get(&path(""), revised("259201000")),
            Step::get(&path(""), revised("86401000")),
            Step::get(&path(""), missing),
        ]);
        let h = harness_with_device(&server.url, Some(machine), device);
        seed_enrollment(&h, pending);

        let mut cases = Vec::new();
        let with_date = json!({"with_waiting_date": true});
        for (name, params, after_floor, date) in [
            ("initial_date", with_date.clone(), false, Some("172801000")),
            ("legacy_pending", json!({}), false, None),
            (
                "date_moves_later",
                with_date.clone(),
                true,
                Some("259201000"),
            ),
            (
                "saved_date_during_floor",
                with_date.clone(),
                false,
                Some("259201000"),
            ),
            (
                "date_moves_earlier",
                with_date.clone(),
                true,
                Some("86401000"),
            ),
        ] {
            if after_floor {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(90)).await;
                tokio::time::resume();
            }
            let reply = call(&h, STATUS, params.clone()).await.unwrap();
            let mut expected = json!({"state":"pending", "enrollment_id": ID});
            if let Some(date) = date {
                expected["activate_after_ms"] = json!(date);
            }
            assert_eq!(reply, expected, "{name}");
            cases.push(json!({"name": name, "request": {"method": STATUS, "params": params}, "reply": reply}));
        }
        assert_eq!(
            call(&h, STATUS, json!({"with_waiting_date": false}))
                .await
                .unwrap(),
            json!({"state":"pending", "enrollment_id": ID})
        );
        for bad in [
            json!({"with_waiting_date": "true"}),
            json!({"with_waiting_date": true, "unexpected": true}),
        ] {
            let (code, error) = call(&h, STATUS, bad).await.unwrap_err();
            assert_eq!(code, REFUSED);
            assert_eq!(error["detail"], json!({"reason": "invalid_request"}));
        }

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(90)).await;
        tokio::time::resume();
        let (code, error) = call(&h, STATUS, with_date.clone()).await.unwrap_err();
        assert_eq!(code, "fed_target_unavailable");
        cases.push(json!({"name": "missing_cloud_date", "request": {"method": STATUS, "params": with_date}, "error": {"code": code, "message": error["message"]}}));
        assert_eq!(server.finish(), 4);

        let bytes = format!(
            "{}\n",
            serde_json::to_string_pretty(&json!({"cases": cases})).unwrap()
        );
        if let Some(output) = std::env::var_os("JOIN_WAITING_DATE_VECTOR_OUTPUT") {
            let output = PathBuf::from(output);
            fs::create_dir_all(&output).unwrap();
            fs::write(output.join("cases.json"), bytes).unwrap();
        } else {
            let published = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/join-waiting-date-v1/cases.json");
            assert_eq!(fs::read_to_string(published).unwrap(), bytes);
        }
    }

    /// A cancelled join is reported as ended, also on the next call after its record is
    /// gone, and its staged key goes with it.
    #[tokio::test]
    async fn status_reports_a_cancelled_join_as_ended_and_discards_its_key() {
        use cortexkit_fed_client::enrollment::PushSealProvider;

        let machine = ed25519_hex(6);
        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let server = Server::new(vec![
            Step::get(&path(""), status(&pair_view(&device, &machine, "pending"))),
            Step::get(
                &path(""),
                status(&pair_view(&device, &machine, "cancelled")),
            ),
        ]);
        let dir = Dir::new();
        let source = dir.source_with(device.clone());
        let context = Arc::new(
            crate::secret_ops::Context::new(
                source.clone(),
                dir.0.join("device.key"),
                &server.url,
                true,
                dir.0.join("store.db"),
                Arc::new(crate::rdv_renew::production(source, &server.url)),
            )
            .unwrap()
            .with_modules(Arc::new(MachineVault::Key(Some(machine.clone())))),
        );
        let h = Harness {
            _dir: dir,
            device,
            context,
        };
        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        let key = material["push_seal_pubkey_hex"]
            .as_str()
            .unwrap()
            .to_owned();
        call(
            &h,
            PROOFS,
            proofs_request(&material, &machine, "Studio computer"),
        )
        .await
        .unwrap();
        call(&h, ADOPT, adopt_params(&h, &machine, CHALLENGE))
            .await
            .unwrap();
        for _ in 0..2 {
            let (code, refusal) = call(&h, STATUS, json!({})).await.unwrap_err();
            assert_eq!(code, REFUSED);
            assert_eq!(refusal["detail"]["enrollment_id"], ID);
        }
        assert!(push(&h).find_staged(&key).unwrap().is_none());
        assert_eq!(server.finish(), 2);
        // A new join starts clean.
        call(&h, MATERIAL, material_params()).await.unwrap();
        assert_eq!(
            call(&h, STATUS, json!({})).await.unwrap(),
            json!({"state": "none"})
        );
    }

    /// `ck account` stops exactly the join that it started. The cases are published as samples,
    /// so none of them holds a key.
    #[tokio::test]
    async fn join_cancel_with_an_id_stops_only_that_join() {
        use cortexkit_fed_client::enrollment::{EnrollmentStore, PushSealProvider};

        const OTHER: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB3";
        const NOWHERE: &str = "http://127.0.0.1:9";
        let machine = ed25519_hex(6);
        let saved = |h: &Harness| h.context.secrets.read_pending().unwrap();
        let mut cases = Vec::new();
        let mut record = |name: &str, id: &str, reply: Result<Value, (String, Value)>| {
            let mut case = json!({"name": name,
                "request": {"method": CANCEL, "params": {"enrollment_id": id}}});
            match reply {
                Ok(reply) => case["reply"] = reply,
                Err((code, refusal)) => {
                    case["error"] = json!({"code": code, "message": refusal["message"],
                        "detail": refusal["detail"]});
                }
            }
            cases.push(case);
        };

        let device = Arc::new(DeviceKeypair::generate().unwrap());
        let view = pair_view(&device, &machine, "pending");
        let server = Server::new(vec![
            Step::get(&path(""), status(&view)),
            Step::post(&path("/proof/challenge"), p_challenge(&view, "withdraw")),
            Step::post(
                &path("/cancel"),
                json!({"enrollment": pair_view(&device, &machine, "cancelled")}),
            ),
        ]);
        let h = harness_with_device(&server.url, Some(machine.clone()), device);
        seed_pending(&h, &machine);
        let reply = call(&h, CANCEL, json!({"enrollment_id": ID})).await;
        assert!(saved(&h).is_none());
        assert_eq!(server.finish(), 3);
        record("this_join_waits", ID, reply);

        for (name, ordinary) in [
            ("another_join_waits", false),
            ("an_ordinary_enrollment_waits", true),
        ] {
            let h = harness(NOWHERE, Some(machine.clone()));
            if ordinary {
                seed_ordinary(&h);
            } else {
                seed_pending(&h, &machine);
            }
            let before = saved(&h);
            let reply = call(&h, CANCEL, json!({"enrollment_id": OTHER})).await;
            assert_eq!(saved(&h), before, "{name}");
            record(name, OTHER, reply);
        }

        let h = harness(NOWHERE, Some(machine.clone()));
        let unreadable = b"{\"format\": 2}".to_vec();
        h.context.secrets.write_pending(&unreadable).unwrap();
        let reply = call(&h, CANCEL, json!({"enrollment_id": ID})).await;
        assert_eq!(saved(&h), Some(unreadable));
        record("the_saved_request_cannot_be_read", ID, reply);

        // Before adopt, a join has only its staged key.
        let h = harness(NOWHERE, Some(machine));
        let material = call(&h, MATERIAL, material_params()).await.unwrap();
        let key = material["push_seal_pubkey_hex"].as_str().unwrap();
        let reply = call(&h, CANCEL, json!({"enrollment_id": ID})).await;
        record("none_waits", ID, reply);
        let reply = call(&h, CANCEL, json!({"enrollment_id": "the-join"})).await;
        record("malformed_id", "the-join", reply);
        let (_, refusal) = call(&h, CANCEL, json!({"enrollment_id": null}))
            .await
            .unwrap_err();
        assert_eq!(refusal["detail"]["reason"], "invalid_request");
        assert!(push(&h).find_staged(key).unwrap().is_some());
        // Without an id, the same call stops it.
        assert_eq!(
            call(&h, CANCEL, json!({})).await.unwrap(),
            json!({"cancelled": true})
        );
        assert!(push(&h).find_staged(key).unwrap().is_none());

        let bytes = format!(
            "{}\n",
            serde_json::to_string_pretty(&json!({ "cases": cases })).unwrap()
        );
        if let Some(output) = std::env::var_os("JOIN_CANCEL_VECTOR_OUTPUT") {
            let output = PathBuf::from(output);
            fs::create_dir_all(&output).unwrap();
            fs::write(output.join("cases.json"), bytes).unwrap();
        } else {
            let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/join-cancel-v1/cases.json");
            assert_eq!(fs::read_to_string(published).unwrap(), bytes);
        }
    }

    #[tokio::test]
    async fn join_cancel_releases_custody_on_terminal_cloud_refusals() {
        use cortexkit_fed_client::enrollment::{EnrollmentStore, PushSealProvider};

        for (status_code, refusal, reason) in [
            (403, "account_not_active", "account not active"),
            (404, "enrollment_not_found", "not found"),
        ] {
            let machine = ed25519_hex(6);
            let server = Server::new(vec![
                Step::get(&path(""), json!({})).refusal(status_code, refusal)
            ]);
            let h = harness(&server.url, Some(machine.clone()));
            let pending = seed_pending(&h, &machine);
            assert_eq!(
                call(&h, CANCEL, json!({})).await.unwrap(),
                json!({"cancelled": true})
            );
            assert!(h.context.secrets.read_pending().unwrap().is_none());
            assert!(push(&h)
                .find_staged(pending.push_seal_pubkey_hex.as_deref().unwrap())
                .unwrap()
                .is_none());
            let (code, result) = call(&h, STATUS, json!({})).await.unwrap_err();
            assert_eq!(code, REFUSED);
            assert_eq!(
                result["detail"],
                json!({"reason": "ended", "enrollment_id": ID})
            );
            assert_eq!(result["message"], format!("the join ended: {reason}"));
            assert_eq!(server.finish(), 1);
        }
    }

    /// Neither command may leave a join in the way because this version can't read its state, and
    /// both say that the cloud may still have it.
    #[tokio::test]
    async fn a_join_with_an_unreadable_state_can_be_stopped() {
        use cortexkit_fed_client::enrollment::EnrollmentStore;

        for command in [CANCEL, crate::secret_ops::WITHDRAW] {
            let machine = ed25519_hex(6);
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let server = Server::new(vec![Step::get(
                &path(""),
                status(&pair_view(&device, &machine, "archived")),
            )]);
            let h = harness_with_device(&server.url, Some(machine.clone()), device);
            seed_pending(&h, &machine);
            let reply = call(&h, command, json!({})).await.unwrap();
            if command == CANCEL {
                assert_eq!(reply["cancelled"], true);
            } else {
                assert_eq!(reply["state"], "given_up");
            }
            let note = reply["note"].as_str().unwrap();
            assert!(note.contains("may still be waiting there"), "{note}");
            assert!(h.context.secrets.read_pending().unwrap().is_none());
            assert_eq!(server.finish(), 1);
            // Nothing blocks the next join.
            call(&h, MATERIAL, material_params()).await.unwrap();
        }
    }

    /// A version that can't read what is saved about a join says how to end it, and both commands
    /// end it. Nothing asks the cloud: the harness has no server.
    #[tokio::test]
    async fn a_saved_join_that_cannot_be_read_can_be_stopped() {
        use cortexkit_fed_client::enrollment::EnrollmentStore;

        for command in [CANCEL, crate::secret_ops::WITHDRAW] {
            let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
            let secrets = &h.context.secrets;
            secrets.write_pending(br#"{"format":2}"#).unwrap();
            for blocked in [MATERIAL, STATUS, crate::secret_ops::LOGIN] {
                let params = if blocked == MATERIAL {
                    material_params()
                } else {
                    json!({})
                };
                let (_, refusal) = call(&h, blocked, params).await.unwrap_err();
                let message = refusal["message"].as_str().unwrap();
                assert!(message.contains("run ck callosum join cancel"), "{message}");
            }
            let reply = call(&h, command, json!({})).await.unwrap();
            if command == CANCEL {
                assert_eq!(reply["cancelled"], true);
            } else {
                assert_eq!(reply["state"], "given_up");
            }
            let note = reply["note"].as_str().unwrap();
            assert!(note.contains("couldn't be read"), "{note}");
            assert!(secrets.read_pending().unwrap().is_none());
            call(&h, MATERIAL, material_params()).await.unwrap();
        }
    }

    /// The cloud refuses to stop a join that was approved, however often the person tries.
    #[tokio::test]
    async fn an_approved_join_cannot_be_stopped_and_the_person_hears_what_helps() {
        use cortexkit_fed_client::enrollment::EnrollmentStore;

        for command in [CANCEL, crate::secret_ops::WITHDRAW] {
            let machine = ed25519_hex(6);
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let view = pair_view(&device, &machine, "active");
            let server = Server::new(vec![
                Step::get(&path(""), status(&view)),
                Step::post(&path("/proof/challenge"), p_challenge(&view, "withdraw")),
                Step::post(&path("/cancel"), json!({})).refusal(409, "enrollment_already_active"),
            ]);
            let h = harness_with_device(&server.url, Some(machine.clone()), device);
            seed_pending(&h, &machine);
            let (code, refusal) = call(&h, command, json!({})).await.unwrap_err();
            assert_eq!(
                refusal["message"],
                "This computer is in your account already, so this join can't be stopped. To \
                 finish it, run ck account login --pair. To take the computer off the account instead, \
                 remove it on another device of yours."
            );
            if command == CANCEL {
                assert_eq!(code, REFUSED);
                assert_eq!(
                    refusal["detail"],
                    json!({"reason": "already_active", "enrollment_id": ID})
                );
            } else {
                assert_eq!(code, "fed_operation_failed");
            }
            assert!(h.context.secrets.read_pending().unwrap().is_some());
            assert_eq!(server.finish(), 3);
        }
    }

    /// Nothing can complete a half-saved sign-in without its key. Every step says how to end it,
    /// and both commands end it. The harness has no server, so nothing asks the cloud.
    #[tokio::test]
    async fn a_sign_in_whose_key_is_gone_can_be_stopped() {
        use cortexkit_fed_client::enrollment::{EnrollmentStore, PushSealProvider};

        for command in [CANCEL, crate::secret_ops::WITHDRAW] {
            let machine = ed25519_hex(6);
            let h = harness("http://127.0.0.1:9", Some(machine.clone()));
            let pending = seed_pending(&h, &machine);
            let key = pending.push_seal_pubkey_hex.unwrap();
            let secrets = &h.context.secrets;
            let transition = json!({
                "credential": {"device_token": active().device_token,
                    "account_signing_key": active().account_signing_key},
                "pending_enrollment_id": ID,
                "push_seal_pubkey_hex": key,
                "previous_push_seal_pubkey_hex": null,
            });
            secrets
                .write_transition(&serde_json::to_vec(&transition).unwrap())
                .unwrap();
            push(&h).discard_staged(&key).unwrap();
            for blocked in [MATERIAL, STATUS, crate::secret_ops::LOGIN] {
                let params = if blocked == MATERIAL {
                    material_params()
                } else {
                    json!({})
                };
                let (_, refusal) = call(&h, blocked, params).await.unwrap_err();
                let message = refusal["message"].as_str().unwrap();
                assert!(
                    message.contains("run ck callosum join cancel"),
                    "{blocked}: {message}"
                );
            }
            let reply = call(&h, command, json!({})).await.unwrap();
            if command == CANCEL {
                assert_eq!(reply["cancelled"], true);
            } else {
                assert_eq!(reply["state"], "given_up");
            }
            let note = reply["note"].as_str().unwrap();
            assert!(note.contains("remove this one there"), "{note}");
            assert!(secrets.read_transition().unwrap().is_none());
            assert!(secrets.read_pending().unwrap().is_none());
            let (code, ended) = call(&h, STATUS, json!({})).await.unwrap_err();
            assert_eq!(code, REFUSED);
            assert_eq!(
                ended["detail"],
                json!({"reason": "ended", "enrollment_id": ID})
            );
            call(&h, MATERIAL, material_params()).await.unwrap();
        }
    }

    /// The same for what a join saves before the cloud knows of it.
    #[tokio::test]
    async fn a_join_attempt_that_cannot_be_read_can_be_stopped() {
        let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
        let store = h.context.secrets.store();
        let field = crate::pair_join::ATTEMPT_FIELD;
        call(&h, MATERIAL, material_params()).await.unwrap();
        let mut attempt = store.enrollment_field(field).unwrap().unwrap();
        attempt["added_later"] = json!(true);
        store.set_enrollment_field(field, &attempt).unwrap();
        call(&h, MATERIAL, material_params())
            .await
            .expect("a member of a newer version is ignored");

        store
            .set_enrollment_field(field, &json!({"format": 2}))
            .unwrap();
        let (_, refusal) = call(&h, MATERIAL, material_params()).await.unwrap_err();
        assert_eq!(refusal["detail"]["reason"], "mismatch");
        let reply = call(&h, CANCEL, json!({})).await.unwrap();
        assert_eq!(reply, json!({"cancelled": true}));
        call(&h, MATERIAL, material_params()).await.unwrap();
    }

    /// Joining again after the account no longer has this computer.
    mod joining_again {
        use super::*;

        const TOKEN_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB4";
        const RENEWAL_CHALLENGE: &str = "/v1/device/token/renew/challenge";

        /// A device token of this computer. `Step` compares static bearers.
        fn token(device: &DeviceKeypair, account: &str, token_id: &str) -> &'static str {
            let claims = json!({
                "account_id": account, "x25519_pubkey_hex": device.public().to_hex(),
                "token_id": token_id, "token_version": "1", "expires_at_ms": "2000000000000",
            });
            Box::leak(
                format!(
                    "{}.seal",
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
                )
                .into_boxed_str(),
            )
        }

        fn sign_in(h: &Harness, token: &str) {
            h.context
                .secrets
                .publish_sign_in(token.into(), active().account_signing_key)
                .unwrap();
        }

        fn leave_harness(
            url: &str,
            machine: Option<String>,
            device: Arc<DeviceKeypair>,
        ) -> Harness {
            let dir = Dir::new();
            let path = dir.0.join("store.db");
            let store = crate::store::FedStore::open(&cortexkit_store::StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: path.to_string_lossy().into_owned(),
                },
            })
            .unwrap();
            store
                .record_public_key(device.public(), device.cloud_signing_public_hex())
                .unwrap();
            let secrets = Arc::new(crate::secret_source::SecretSource::from_keypair(
                device.clone(),
                Arc::new(store),
            ));
            secrets.initialize_credential(&dir.credential()).unwrap();
            let context = crate::secret_ops::Context::new(
                secrets.clone(),
                dir.0.join("device.key"),
                url,
                true,
                path,
                Arc::new(crate::rdv_renew::production(secrets, url)),
            )
            .unwrap()
            .with_modules(Arc::new(MachineVault::Key(machine)));
            Harness {
                _dir: dir,
                device,
                context: Arc::new(context),
            }
        }

        async fn leave_call(h: &Harness, answer: Option<bool>) -> Result<Value, (String, Value)> {
            use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
            let mut asks = 0;
            let outcome = crate::pair_join::join_leave::leave(
                Some(h.context.clone()),
                Some(&Principal::Direct),
                &json!({"params": {}}),
                |question| {
                    asks += 1;
                    assert!(question.english().starts_with("Take \""));
                    assert!(question.english().chars().count() <= 200);
                    let yes = answer.expect("a retry must not ask again");
                    async move {
                        yes.then_some(())
                            .ok_or(OperatorConfirmError::PresenceUnavailable)
                    }
                },
            )
            .await;
            assert_eq!(asks, usize::from(answer.is_some()), "{outcome:?}");
            match outcome {
                HandlerOutcome::Response(bytes) => Ok(serde_json::from_slice(&bytes).unwrap()),
                HandlerOutcome::Error { code, message } => Err((code, json!({"message": message}))),
                HandlerOutcome::ErrorWithDetail {
                    code,
                    detail,
                    message,
                } => Err((code, json!({"detail": detail, "message": message}))),
                other => panic!("expected a join leave result, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn join_leave_resumes_at_each_break_and_keeps_unrelated_pairings() {
            for interrupted in [
                "no break",
                "before reply",
                "after reply",
                "after sign-out",
                "between unpairs",
            ] {
                let device = Arc::new(DeviceKeypair::generate().unwrap());
                let own = removal(&device, "pending");
                let challenge = d_challenge(&own, &device, "authorize");
                let check =
                    || Step::post("/v1/device/removals/self/challenge", &challenge).bearer(None);
                let revoke = || {
                    Step::post(
                        "/v1/device/removals/self",
                        json!({"removal": removal(&device, "removed")}),
                    )
                    .bearer(None)
                    .check(signature_check(
                        &device,
                        &challenge.transcript,
                        "signature",
                    ))
                };
                let mut steps = vec![check(), check(), check()];
                let before_reply = interrupted == "before reply";
                for _ in 0..if before_reply { 2 } else { 1 } {
                    let mut signed = revoke();
                    signed.disconnect = before_reply;
                    steps.push(signed);
                }
                if before_reply || interrupted == "after reply" {
                    steps.push(check().refusal(404, "removal_not_found"));
                }
                let expected_requests = steps.len();
                let server = Server::new(steps);
                let h = leave_harness(&server.url, None, device.clone());
                sign_in(&h, token(&device, ACCOUNT, TOKEN_ID));
                let store = h.context.secrets.store();
                let binding = store.qr_account_binding().unwrap().unwrap();
                let mut peers = [(); 3].map(|()| DeviceKeypair::generate().unwrap().public());
                peers.sort_by_key(|key| key.to_hex());
                let db = rusqlite::Connection::open(&h.context.store_path).unwrap();
                for (i, peer) in peers.iter().enumerate() {
                    db.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter)
                        VALUES (?1, 'local_verified', 1, '0', 'computer', 1)", [peer.to_hex()]).unwrap();
                    if i < 2 {
                        db.execute("INSERT INTO rdv_peer_accounts (peer_pubkey_hex, binding) VALUES (?1, ?2)",
                            [&peer.to_hex(), &binding]).unwrap();
                    }
                }
                let (code, no) = leave_call(&h, Some(false)).await.unwrap_err();
                assert_eq!(code, REFUSED);
                assert_eq!(no["detail"]["reason"], "not_confirmed");
                assert!(h.context.secrets.token().is_ok());
                assert_eq!(store.account_roster_keys(&binding).unwrap(), peers[..2]);

                match interrupted {
                    "after reply" => db.execute_batch("CREATE TRIGGER break_leave BEFORE UPDATE ON fed_enrollment_state
                        WHEN NEW.name = 'join_leave' AND json_extract(NEW.value_json,'$.phase') = 'removed'
                        BEGIN SELECT RAISE(ABORT, 'cannot save removal'); END;").unwrap(),
                    "after sign-out" => crate::blocking::fault::arm_panic("read account pairings to end"),
                    "between unpairs" => db.execute_batch(&format!("CREATE TRIGGER break_leave BEFORE DELETE ON roster
                        WHEN OLD.peer_pubkey_hex = '{}' BEGIN SELECT RAISE(ABORT, 'cannot unpair'); END;", peers[1].to_hex())).unwrap(),
                    _ => {}
                }
                let left = json!({"left": ACCOUNT});
                let first = leave_call(&h, Some(true)).await;
                if interrupted == "no break" {
                    assert_eq!(first.unwrap(), left);
                } else {
                    let (code, unavailable) = first.unwrap_err();
                    assert_eq!(
                        code, "fed_target_unavailable",
                        "{interrupted}: {unavailable}"
                    );
                    assert!(unavailable["message"]
                        .as_str()
                        .unwrap()
                        .contains("same command again"));
                    let signed_in = matches!(interrupted, "before reply" | "after reply");
                    assert_eq!(
                        h.context.secrets.token().is_ok(),
                        signed_in,
                        "{interrupted}"
                    );
                    let still_paired = if interrupted == "between unpairs" {
                        &peers[1..2]
                    } else {
                        &peers[..2]
                    };
                    assert_eq!(
                        store.account_roster_keys(&binding).unwrap(),
                        still_paired,
                        "{interrupted}"
                    );
                    db.execute_batch("DROP TRIGGER IF EXISTS break_leave")
                        .unwrap();
                    assert_eq!(leave_call(&h, None).await.unwrap(), left);
                }
                assert_eq!(leave_call(&h, None).await.unwrap(), left);
                assert!(h.context.secrets.token().is_err());
                let removal = store.own_removal().unwrap().unwrap();
                assert_eq!(removal.asked_here, Some(true), "{interrupted}");
                assert!(store.account_roster_keys(&binding).unwrap().is_empty());
                assert!(store.roster_entry(peers[2]).unwrap().is_some());
                assert_eq!(server.finish(), expected_requests, "{interrupted}");
            }
        }

        fn save_leave_approval(h: &Harness, machine: &str, request: &str, id: u8) -> PublicKey {
            use cortexkit_fed_client::control::account_binding_for_pin;
            use fed_store::store::{
                ApprovalDevice, ApprovalDeviceClass, ApprovalSource, ComputerApproval,
                NewComputerJoin, SaveApproval,
            };
            let pin = active().account_signing_key;
            let approver = DeviceKeypair::generate().unwrap();
            let material = NewComputerJoin {
                name: "This studio".into(),
                account: ACCOUNT.into(),
                pin: pin.clone(),
                machine_key_id: MACHINE_KEY_ID.into(),
                machine_public_key: machine.into(),
                connect_only: false,
            };
            let approval = ComputerApproval {
                id: [id; 16],
                run: [id; 32],
                account_binding: account_binding_for_pin(ACCOUNT, &pin),
                request: Some(request.into()),
                approver: approver.public(),
                approver_name: "Laptop".into(),
                approver_class: ApprovalDeviceClass::Computer,
                source: ApprovalSource::ExchangeNew,
                effective_after_ms: 600_000,
                devices: vec![ApprovalDevice {
                    key: approver.public(),
                    class: ApprovalDeviceClass::Computer,
                    ed25519: Some(
                        hex::decode(approver.cloud_signing_public_hex().unwrap())
                            .unwrap()
                            .try_into()
                            .unwrap(),
                    ),
                    machine_id: Some(subc_protocol::MachineId::parse(&"12".repeat(16)).unwrap()),
                    name: "Laptop".into(),
                    machine_key: None,
                    enrollment_id: None,
                    replaces: None,
                    phone_proof: None,
                }],
            };
            assert!(matches!(
                h.context
                    .secrets
                    .store()
                    .new_computer_save_approval(
                        h.device.public(),
                        &approval,
                        &material,
                        request,
                        fed_core::time::now_ms()
                    )
                    .unwrap(),
                SaveApproval::Stored(_)
            ));
            approver.public()
        }

        #[tokio::test]
        async fn join_leave_ends_the_wait_with_or_without_pending_enrollment() {
            use cortexkit_fed_client::enrollment::EnrollmentStore;
            for kind in ["approval only", "pending", "active", "wrong key"] {
                let device = Arc::new(DeviceKeypair::generate().unwrap());
                let machine = ed25519_hex(6);
                let mut steps = Vec::new();
                if kind == "pending" {
                    steps
                        .push(Step::get(&path(""), json!({})).refusal(503, "approval_unavailable"));
                    steps.push(Step::get(
                        &path(""),
                        status(&pair_view(&device, &machine, "cancelled")),
                    ));
                } else if kind != "approval only" {
                    let mut view = pair_view(&device, &machine, "active");
                    view.access_ready = true;
                    let mut collected = active();
                    collected.device_token = token(&device, ACCOUNT, TOKEN_ID).into();
                    if kind == "wrong key" {
                        collected.account_signing_key =
                            AccountSigningKeyPair::from_seed("other-key", [18; 32]).pin();
                    }
                    steps.extend([
                        Step::get(&path(""), status(&view)),
                        Step::post(&path("/proof/challenge"), p_challenge(&view, "withdraw")),
                        Step::post(&path("/cancel"), json!({}))
                            .refusal(409, "enrollment_already_active"),
                        Step::get(&path(""), status(&view)),
                        Step::post(&path("/proof/challenge"), p_challenge(&view, "collect")),
                        Step::post(&path("/collect"), EnrollmentSuccess::Active(collected)),
                    ]);
                    if kind == "active" {
                        steps.extend(self_removal(&device, "removed"));
                    }
                }
                let expected_requests = steps.len();
                let server = Server::new(steps);
                let h = leave_harness(&server.url, Some(machine.clone()), device.clone());
                let store = h.context.secrets.store();
                let source = &h.context.secrets;
                let pin = active().account_signing_key;
                if kind != "approval only" {
                    let mut pending = seed_pending(&h, &machine);
                    pending.add_computer_pin = Some(pin.clone());
                    source
                        .write_pending(&serde_json::to_vec(&pending).unwrap())
                        .unwrap();
                }
                let approver = save_leave_approval(&h, &machine, ID, 4);
                let now = fed_core::time::now_ms();
                let first = leave_call(&h, Some(true)).await;
                let left = json!({"left":ACCOUNT});
                if kind == "pending" {
                    let (code, unavailable) = first.unwrap_err();
                    assert_eq!(code, "fed_target_unavailable", "{unavailable}");
                    assert!(source.read_pending().unwrap().is_some());
                    assert!(
                        store
                            .new_computer_saved(Some(ID), now)
                            .unwrap()
                            .unwrap()
                            .ended
                    );
                    let (code, _) = call(&h, STATUS, json!({})).await.unwrap_err();
                    assert_eq!(
                        code, "fed_target_unavailable",
                        "status must leave the pending record alone"
                    );
                    assert_eq!(leave_call(&h, None).await.unwrap(), left);
                } else {
                    assert_eq!(first.unwrap(), left, "{kind}");
                }
                assert_eq!(leave_call(&h, None).await.unwrap(), left);
                assert!(source.read_pending().unwrap().is_none());
                assert!(source.token().is_err());
                assert!(
                    store
                        .new_computer_saved(Some(ID), now)
                        .unwrap()
                        .unwrap()
                        .ended
                );
                assert!(store.roster_entry(approver).unwrap().is_none());
                assert_eq!(server.finish(), expected_requests, "{kind}");
            }
        }

        #[tokio::test]
        async fn join_leave_receipt_is_replaced_by_a_new_code_or_join_material() {
            let machine = ed25519_hex(6);
            let left = json!({"left":ACCOUNT});
            for by_code in [true, false] {
                let h = leave_harness(
                    "http://127.0.0.1:9",
                    Some(machine.clone()),
                    Arc::new(DeviceKeypair::generate().unwrap()),
                );
                let store = h.context.secrets.store();
                store
                    .record_machine_id(&subc_protocol::MachineId::parse(&"a0".repeat(16)).unwrap())
                    .unwrap();
                save_leave_approval(&h, &machine, ID, 4);
                assert_eq!(leave_call(&h, Some(true)).await.unwrap(), left);
                assert_eq!(leave_call(&h, None).await.unwrap(), left);
                let code_params = json!({"request": FLOW, "find": "1234"});
                if by_code {
                    new_join_start(&h, new_join_params(FLOW, &machine, false), true)
                        .await
                        .unwrap();
                    call(&h, crate::new_computer_join::CODE, code_params.clone())
                        .await
                        .unwrap();
                } else {
                    call(&h, MATERIAL, material_params()).await.unwrap();
                }
                let (code, refusal) = leave_call(&h, None).await.unwrap_err();
                assert_eq!(code, REFUSED);
                assert_eq!(refusal["detail"]["reason"], "not_in_account");
                save_leave_approval(&h, &machine, FLOW, 5);
                assert_eq!(leave_call(&h, Some(true)).await.unwrap(), left);
                assert!(
                    store
                        .new_computer_saved(Some(FLOW), fed_core::time::now_ms())
                        .unwrap()
                        .unwrap()
                        .ended
                );
                assert!(call(&h, crate::new_computer_join::CODE, code_params)
                    .await
                    .is_err());
            }
        }

        #[tokio::test]
        async fn join_leave_asks_again_for_another_account_or_a_new_warning() {
            const OTHER_ACCOUNT: &str = "01K00000000000000000000D01";
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let own = removal(&device, "pending");
            let other = RemovalView {
                account: OTHER_ACCOUNT.into(),
                ..own.clone()
            };
            let check = |view: &RemovalView| {
                Step::post(
                    "/v1/device/removals/self/challenge",
                    d_challenge(view, &device, "authorize"),
                )
                .bearer(None)
            };
            let server = Server::new(vec![
                check(&own),
                check(&own).refusal(429, "rate_limited").retry(421),
                check(&other),
                check(&other).last_approver("true"),
                check(&other).last_approver("true"),
                check(&other).last_approver("true"),
                Step::post(
                    "/v1/device/removals/self",
                    json!({"removal": RemovalView {
                        state: "removed".into(), ..other
                    }}),
                )
                .bearer(None),
            ]);
            let h = leave_harness(&server.url, None, device.clone());
            let (code, refusal) = leave_call(&h, None).await.unwrap_err();
            assert_eq!(code, REFUSED);
            assert_eq!(refusal["detail"]["reason"], "not_in_account");
            sign_in(&h, token(&device, ACCOUNT, TOKEN_ID));
            let (code, refusal) = leave_call(&h, Some(true)).await.unwrap_err();
            assert_eq!(code, "fed_target_unavailable");
            assert_eq!(
                refusal,
                json!({
                    "message": "There were too many tries. Try again in 8 minutes.",
                    "detail": {
                        "cloud_code": "rate_limited", "http_status": 429, "retry_after_s": 421,
                    },
                })
            );
            sign_in(&h, token(&device, OTHER_ACCOUNT, TOKEN_ID));
            let (code, refusal) = leave_call(&h, Some(true)).await.unwrap_err();
            assert_eq!(code, REFUSED);
            assert_eq!(refusal["detail"]["reason"], "not_confirmed");
            assert!(refusal["message"]
                .as_str()
                .unwrap()
                .contains("review that warning"));
            assert!(h.context.secrets.token().is_ok());
            assert_eq!(
                leave_call(&h, Some(true)).await.unwrap(),
                json!({"left": OTHER_ACCOUNT})
            );
            assert_eq!(server.finish(), 7);
        }

        /// An older copy of the store was put back, and it knows neither the account of the
        /// credential nor that account's key. Waiting doesn't help then, only a new sign-in.
        #[tokio::test]
        async fn a_credential_whose_account_the_store_forgot_does_not_stop_a_join() {
            let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
            sign_in(&h, token(&h.device, ACCOUNT, TOKEN_ID));
            let store = h.context.secrets.store();
            // The service would have to say whether this sign-in still counts.
            let (code, _) = call(&h, MATERIAL, material_params()).await.unwrap_err();
            assert_eq!(code, "fed_target_unavailable");
            assert_eq!(h.context.secrets.sign_in_fault(), Ok(None));
            let mut other = active().account_signing_key;
            other.ed25519_pubkey_hex = ed25519_hex(8);
            assert_ne!(other, active().account_signing_key);
            store
                .set_sign_in_fields(&[
                    ("account_signing_key", json!(other)),
                    ("account_id", json!(ACCOUNT)),
                ])
                .unwrap();
            // A saved key that doesn't fit the credential stays an error.
            let (code, refusal) = call(&h, MATERIAL, material_params()).await.unwrap_err();
            assert_eq!(code, REFUSED);
            assert_eq!(refusal["detail"], json!({"reason": "account_key_mismatch"}));

            store.record_removed_computer(ACCOUNT, 1).unwrap();
            store.set_sign_in_fields(&[]).unwrap();
            assert!(h.context.secrets.authentication_credential().is_err());
            call(&h, MATERIAL, material_params()).await.unwrap();
        }

        #[derive(Clone, Copy, Debug)]
        enum Left {
            /// The store knows the account, and the vault has no credential.
            Account,
            /// The vault has the credential of another account.
            OtherAccount,
            /// The vault has a credential of the same account, saved with another key.
            OtherKey,
        }

        /// A store and a vault that don't fit each other, as after an older copy of the store.
        fn half_a_sign_in(h: &Harness, left: Left) {
            sign_in(h, token(&h.device, ACCOUNT, TOKEN_ID));
            let secrets = &h.context.secrets;
            let kept = [
                ("account_signing_key", json!(active().account_signing_key)),
                ("account_id", json!(ACCOUNT)),
            ];
            match left {
                Left::Account => fs::remove_file(h._dir.credential()).unwrap(),
                Left::OtherAccount => {
                    sign_in(h, token(&h.device, "01ARZ3NDEKTSV4RRFFQ69G5FB1", TOKEN_ID));
                }
                Left::OtherKey => secrets
                    .publish_sign_in(
                        token(&h.device, ACCOUNT, TOKEN_ID).into(),
                        AccountSigningKeyPair::from_seed("reset-key", [8; 32]).pin(),
                    )
                    .unwrap(),
            }
            secrets.store().set_sign_in_fields(&kept).unwrap();
            // Load the credential again, as the program does at its start.
            secrets.initialize_credential(&h._dir.credential()).unwrap();
        }

        /// The account is known and its credential is gone, or the credential is another
        /// account's: a new sign-in is the only way back, so a join goes on. The saved key still
        /// counts for a sign-in to that account, until the person gives it up.
        #[tokio::test]
        async fn half_a_sign_in_does_not_stop_a_join_and_keeps_the_known_key() {
            for left in [Left::Account, Left::OtherAccount] {
                let machine = ed25519_hex(6);
                let device = Arc::new(DeviceKeypair::generate().unwrap());
                let new = token(&device, ACCOUNT, "01ARZ3NDEKTSV4RRFFQ69G5FB5");
                let reset = AccountSigningKeyPair::from_seed("reset-key", [8; 32]);
                let mut steps = collect(&device, &machine, new, &reset);
                steps.extend(collect(&device, &machine, new, &reset));
                let server = Server::new(steps);
                let h = harness_with_device(&server.url, Some(machine.clone()), device);
                half_a_sign_in(&h, left);
                call(&h, MATERIAL, material_params())
                    .await
                    .unwrap_or_else(|refusal| panic!("{left:?}: {refusal:?}"));

                seed_pending(&h, &machine);
                let (code, refusal) = call(&h, STATUS, json!({})).await.unwrap_err();
                assert_eq!(code, REFUSED, "{left:?}");
                assert_eq!(
                    refusal["detail"],
                    json!({"reason": "account_key_mismatch", "enrollment_id": ID}),
                    "{left:?}"
                );
                let (accepted, asked) = accept(&h, json!({}), Ok(())).await;
                assert!(asked, "{left:?}");
                assert_eq!(
                    replied(accepted),
                    json!({"state": "active", "enrollment_id": ID, "account": ACCOUNT}),
                    "{left:?}"
                );
                assert_eq!(h.context.secrets.token().unwrap(), new);
                assert_eq!(server.finish(), 6);
            }
        }

        /// Another key of the same account stops every way in, until the person says that the
        /// account was reset. That gives up only the key that the question was about.
        #[tokio::test]
        async fn another_key_of_the_same_account_needs_the_persons_consent_first() {
            use subc_client_rs::OperatorConfirmError;

            let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
            half_a_sign_in(&h, Left::OtherKey);
            let secrets = &h.context.secrets;
            let known = Some((ACCOUNT.to_owned(), active().account_signing_key));
            let refused = || async {
                let (code, refusal) = call(&h, MATERIAL, material_params()).await.unwrap_err();
                assert_eq!(code, REFUSED);
                assert_eq!(refusal["detail"], json!({"reason": "account_key_mismatch"}));
                // `ck callosum enroll` compares with this.
                let compared =
                    cortexkit_fed_client::CredentialStore::account_pin(secrets.as_ref()).unwrap();
                assert_eq!(compared, known);
            };
            refused().await;
            let (_, asked) = accept(&h, json!({}), Err(OperatorConfirmError::Declined)).await;
            assert!(asked);
            refused().await;

            // The saved key changes while the question is open.
            let outcome = crate::pair_join::accept_new_key(
                Some(h.context.clone()),
                Some(&Principal::Direct),
                &json!({"params": {}}),
                |_| {
                    let mut other = active().account_signing_key;
                    other.ed25519_pubkey_hex = ed25519_hex(9);
                    secrets
                        .store()
                        .set_sign_in_fields(&[
                            ("account_signing_key", json!(other)),
                            ("account_id", json!(ACCOUNT)),
                        ])
                        .unwrap();
                    async { Ok(()) }
                },
            )
            .await;
            assert!(
                !matches!(outcome, subc_client_rs::HandlerOutcome::Response(_)),
                "{outcome:?}"
            );
            assert!(secrets.kept_account_key().unwrap().is_some());

            let (accepted, _) = accept(&h, json!({}), Ok(())).await;
            assert_eq!(replied(accepted), json!({"state": "none"}));
            assert_eq!(secrets.kept_account_key().unwrap(), None);
            call(&h, MATERIAL, material_params()).await.unwrap();
        }

        /// A trust backup names the account, and a new computer's vault has no sign-in.
        #[tokio::test]
        async fn a_computer_restored_from_a_trust_backup_joins_its_account_again() {
            use crate::store::{export_trust_document, import_trust_document, FedStore};

            let dir = Dir::new();
            let open = |folder: &Path| {
                fs::create_dir_all(folder).unwrap();
                let store = FedStore::open(&cortexkit_store::StorageDescriptor {
                    module_id: "callosum".into(),
                    storage_namespace: "default".into(),
                    isolation: cortexkit_store::Isolation::Module,
                    backend: cortexkit_store::StorageBackend::Sqlite {
                        path: folder.join("store.db").to_string_lossy().into_owned(),
                    },
                })
                .unwrap();
                let device = Arc::new(DeviceKeypair::generate().unwrap());
                let secrets =
                    crate::secret_source::SecretSource::from_keypair(device, Arc::new(store));
                secrets
                    .initialize_credential(&folder.join("credential.json"))
                    .unwrap();
                Arc::new(secrets)
            };
            let (old, new) = (dir.0.join("old"), dir.0.join("new"));
            let secrets = open(&old);
            let signed_in = token(&secrets.keypair(), ACCOUNT, TOKEN_ID);
            secrets
                .publish_sign_in(signed_in.into(), active().account_signing_key)
                .unwrap();
            drop(secrets);
            let backup = export_trust_document(&old.join("store.db")).unwrap();
            fs::create_dir_all(&new).unwrap();
            import_trust_document(&backup.bytes, &new, None).unwrap();
            let secrets = open(&new);
            assert_eq!(
                secrets.kept_account_key().unwrap(),
                Some((ACCOUNT.to_owned(), active().account_signing_key)),
                "a sign-in is compared with the key from the backup"
            );
            let url = "http://127.0.0.1:9";
            let context = crate::secret_ops::Context::new(
                secrets.clone(),
                new.join("device.key"),
                url,
                true,
                new.join("store.db"),
                Arc::new(crate::rdv_renew::production(secrets, url)),
            )
            .unwrap()
            .with_modules(Arc::new(MachineVault::Key(Some(ed25519_hex(6)))));
            let outcome = Arc::new(context)
                .handle(MATERIAL, Some(&Principal::Direct), material_params())
                .await;
            assert!(
                matches!(outcome, subc_client_rs::HandlerOutcome::Response(_)),
                "{outcome:?}"
            );
        }

        fn self_removal(device: &DeviceKeypair, state: &str) -> Vec<Step> {
            let challenge = d_challenge(&removal(device, "pending"), device, "authorize");
            vec![
                Step::post("/v1/device/removals/self/challenge", challenge).bearer(None),
                Step::post(
                    "/v1/device/removals/self",
                    json!({"removal": removal(device, state)}),
                )
                .bearer(None),
            ]
        }

        async fn remove_this_computer(h: &Harness) -> Value {
            let own = removal(&h.device, "pending");
            call(h, crate::secret_ops::REMOVE, own_removal_params(&own))
                .await
                .unwrap()
        }

        fn own_removal_params(own: &RemovalView) -> Value {
            json!({
                "target": own.target_device_id,
                "confirmed": confirmed_removal_target(own),
                "code": own.validate().unwrap(),
            })
        }

        #[tokio::test]
        async fn self_removal_preview_requires_a_valid_own_challenge_and_never_signs() {
            use crate::secret_ops::SELF_REMOVAL_PREVIEW;
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let mut own = removal(&device, "pending");
            // This preview test needs a local sign-in, so use generated keys
            // and a synthetic transcript. The IDs and nonce come from the
            // `last approver: phone self challenge` recording in removals-other-v1.1.
            own.account = "01K00000000000000000000D01".into();
            own.removal_id = "01R0JWVT4007Z3CM3Y0VGWHP77".into();
            let mut challenge = d_challenge(&own, &device, "authorize");
            challenge.challenge_id = "01R0JWVT402GFTAZHNMJQTGES6".into();
            challenge.nonce = "Rzislha7OFft2cgBLRXBULp7G876Jz9G6mVxECOhSHY".into();
            challenge.expires_at_ms = "1924779900000".into();
            challenge.lifecycle_generation = "1".into();
            let (account, id) = (&own.account, &own.target_device_id);
            challenge.transcript = format!(
                "ck-device-removal-authorize-v1|account.cortexkit.io|{account}|1|{}|1|revoke|rendezvous|{id}|1|{}|rendezvous|{id}|1|-|{}|{}|{}",
                own.removal_id, own.target_approval_fingerprint, challenge.challenge_id, challenge.nonce, challenge.expires_at_ms,
            );
            let mut invalid = challenge.clone();
            invalid.transcript.push('!');
            let check = {
                let expected = json!({"account":account,"target_roster":"rendezvous","target_device_id":id,"actor_key_id":"-","kind":"revoke"});
                move |request: &Request| assert_eq!(request.body, expected)
            };
            let preview = |c: &RemovalChallenge| {
                Step::post("/v1/device/removals/self/challenge", c).bearer(None)
            };
            let server = Server::new(vec![
                preview(&challenge).last_approver("true").check(check),
                preview(&challenge),
                preview(&challenge).last_approver("false"),
                preview(&invalid).last_approver("true"),
                preview(&challenge)
                    .last_approver("true")
                    .refusal(409, "challenge_expired"),
                preview(&challenge).last_approver("true"),
            ]);
            let h = harness_with_device(&server.url, None, device);
            sign_in(&h, token(&h.device, account, TOKEN_ID));
            let target = json!(confirmed_removal_target(&own));
            let unauthorized = crate::secret_ops::handle(
                Some(Arc::clone(&h.context)),
                SELF_REMOVAL_PREVIEW,
                None,
                json!({"params":target}),
            )
            .await;
            assert!(
                matches!(unauthorized, subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
            );
            let mut other = target.clone();
            other["id"] = json!("0".repeat(64));
            let (code, error) = call(&h, SELF_REMOVAL_PREVIEW, other).await.unwrap_err();
            assert_eq!(code, "fed_operation_failed");
            assert!(error["message"]
                .as_str()
                .unwrap()
                .contains("exact public keys"));
            for warns in [true, false, false] {
                assert_eq!(
                    call(&h, SELF_REMOVAL_PREVIEW, target.clone())
                        .await
                        .unwrap(),
                    json!({"account":account,"target":target,"last_approver_warning":warns}),
                );
            }
            for message in [
                "context does not match the requested card",
                "challenge_expired",
            ] {
                let (code, error) = call(&h, SELF_REMOVAL_PREVIEW, target.clone())
                    .await
                    .unwrap_err();
                assert_eq!(code, "fed_operation_failed");
                assert!(
                    error["message"].as_str().unwrap().contains(message),
                    "{error}"
                );
            }
            let (code, error) = call(&h, crate::secret_ops::REMOVE, own_removal_params(&own))
                .await
                .unwrap_err();
            assert_eq!(code, "fed_operation_failed");
            assert!(error["message"]
                .as_str()
                .unwrap()
                .contains("last-approver warning needs confirmation"));
            assert_eq!(server.finish(), 6);
        }

        #[tokio::test]
        async fn self_removal_stale_retry_only_signs_with_the_warning_acknowledged() {
            use crate::secret_ops::REMOVE;
            const FRESH: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let own = removal(&device, "pending");
            let first = d_challenge(&own, &device, "authorize");
            let mut fresh = first.clone();
            fresh.challenge_id = FRESH.into();
            fresh.transcript = first.transcript.replace(CHALLENGE, FRESH);
            let challenge = |c: &RemovalChallenge| {
                Step::post("/v1/device/removals/self/challenge", c).bearer(None)
            };
            for acknowledged in [false, true] {
                let mut initial = challenge(&first);
                if acknowledged {
                    initial = initial.last_approver("true");
                }
                let mut steps = vec![
                    initial,
                    Step::post("/v1/device/removals/self", Value::Null)
                        .bearer(None)
                        .check(signature_check(&device, &first.transcript, "signature"))
                        .refusal(409, "challenge_expired"),
                    challenge(&fresh).last_approver("true"),
                ];
                if acknowledged {
                    steps.push(
                        Step::post(
                            "/v1/device/removals/self",
                            json!({"removal":removal(&device,"removed")}),
                        )
                        .bearer(None)
                        .check(signature_check_for(
                            &device,
                            &fresh.transcript,
                            "signature",
                            FRESH,
                        )),
                    );
                }
                let server = Server::new(steps);
                let h = harness_with_device(&server.url, None, Arc::clone(&device));
                sign_in(&h, token(&device, ACCOUNT, TOKEN_ID));
                let mut params = own_removal_params(&own);
                params["self_removal_preview_account"] = json!(ACCOUNT);
                if acknowledged {
                    params["acknowledged_last_approver_account"] = json!(ACCOUNT);
                }
                let reply = call(&h, REMOVE, params).await;
                if acknowledged {
                    assert_eq!(reply.unwrap()["state"], "removed");
                    assert_eq!(server.finish(), 4);
                } else {
                    let (code, error) = reply.unwrap_err();
                    assert_eq!(code, "fed_operation_failed");
                    assert!(error["message"]
                        .as_str()
                        .unwrap()
                        .contains("last-approver warning needs confirmation"));
                    assert!(error["message"]
                        .as_str()
                        .unwrap()
                        .contains("Run the remove command again"));
                    assert_eq!(signed_out(&h), None);
                    assert_eq!(server.finish(), 3);
                }
            }
        }

        #[tokio::test]
        async fn self_removal_refuses_changed_preview_account_and_unbound_acknowledgment() {
            use crate::secret_ops::{REMOVE, SELF_REMOVAL_PREVIEW};
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let own = removal(&device, "pending");
            let challenge = d_challenge(&own, &device, "authorize");
            let server = Server::new(vec![Step::post(
                "/v1/device/removals/self/challenge",
                &challenge,
            )
            .bearer(None)]);
            let h = harness_with_device(&server.url, None, device);
            sign_in(&h, token(&h.device, ACCOUNT, TOKEN_ID));
            let preview = call(
                &h,
                SELF_REMOVAL_PREVIEW,
                json!(confirmed_removal_target(&own)),
            )
            .await
            .unwrap();
            assert_eq!(preview["last_approver_warning"], false);

            let mut params = own_removal_params(&own);
            params["acknowledged_last_approver_account"] = json!(ACCOUNT);
            let (code, error) = call(&h, REMOVE, params.clone()).await.unwrap_err();
            assert_eq!(code, "fed_bad_request");
            assert!(error["message"]
                .as_str()
                .unwrap()
                .contains("Run the remove command again"));

            params["self_removal_preview_account"] = preview["account"].clone();
            let mut other = params.clone();
            other["target"] = json!(DeviceKeypair::generate().unwrap().public().to_hex());
            let (code, error) = call(&h, REMOVE, other).await.unwrap_err();
            assert_eq!(code, "fed_bad_request");
            assert!(error["message"]
                .as_str()
                .unwrap()
                .contains("only self-removal can use a self-removal preview"));

            params
                .as_object_mut()
                .unwrap()
                .remove("acknowledged_last_approver_account");
            sign_in(&h, token(&h.device, "01K00000000000000000000D01", TOKEN_ID));
            let (code, error) = call(&h, REMOVE, params).await.unwrap_err();
            assert_eq!(code, "fed_operation_failed");
            assert!(error["message"]
                .as_str()
                .unwrap()
                .contains("account changed"));
            assert_eq!(server.finish(), 1);
        }

        #[tokio::test]
        async fn a_computer_that_removed_itself_can_join_again() {
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let server = Server::new(self_removal(&device, "removed"));
            let h = harness_with_device(&server.url, Some(ed25519_hex(6)), device);
            sign_in(&h, token(&h.device, ACCOUNT, TOKEN_ID));

            assert_eq!(remove_this_computer(&h).await["state"], "removed");
            let material = call(&h, MATERIAL, material_params())
                .await
                .expect("a removed computer must be able to join again");
            assert_eq!(
                material["x25519_pubkey_hex"],
                h.device.public().to_hex(),
                "it joins with the key it had"
            );
            assert_eq!(server.finish(), 2, "the removal's answer is proof enough");
            let record = h
                .context
                .secrets
                .store()
                .enrollment_field("removed_from_account")
                .unwrap()
                .unwrap();
            assert_eq!(record["account_id"], ACCOUNT);
            assert!(record["removed_at_ms"].as_u64().unwrap() > 0);
            let store = h.context.secrets.store();
            assert!(store.outside_shared_permissions().unwrap());
            assert!(!h._dir.credential().exists());
        }

        /// The reply keeps the code of a failed removal and says what the person has to know.
        #[tokio::test]
        async fn a_removal_without_a_confirmation_says_that_it_may_have_counted() {
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let mut steps = self_removal(&device, "removed");
            steps[1].disconnect = true;
            let mut repeat = self_removal(&device, "removed").pop().unwrap();
            repeat.disconnect = true;
            steps.push(repeat);
            let server = Server::new(steps);
            let h = harness_with_device(&server.url, Some(ed25519_hex(6)), device);
            sign_in(&h, token(&h.device, ACCOUNT, TOKEN_ID));
            let own = removal(&h.device, "pending");
            let reply = call(&h, crate::secret_ops::REMOVE, own_removal_params(&own)).await;
            assert_eq!(
                reply,
                Err((
                    "fed_operation_failed".into(),
                    json!({
                        "message": crate::device_approvals::UNCONFIRMED,
                        "detail": {"reason": "unconfirmed"},
                    })
                ))
            );
            assert_eq!(server.finish(), 3);
            assert_eq!(signed_out(&h), None);
        }

        fn renewal_challenge(token: &'static str) -> Step {
            Step::post(
                RENEWAL_CHALLENGE,
                json!({"challenge_id": CHALLENGE, "nonce": NONCE, "expires_at_ms": "2000000000000"}),
            )
            .bearer(Some(token))
            .check(|request| assert_eq!(request.body, Value::Null))
        }

        fn signed_out(h: &Harness) -> Option<crate::secret_source::SignedOut> {
            h.context.secrets.signed_out().unwrap()
        }

        /// A removal that the service has recorded but not finished isn't proof by itself;
        /// the check that follows it is. `removal_conflict` says the same: the removal is
        /// stored, and only a later step failed.
        #[tokio::test]
        async fn a_removal_that_is_still_retiring_is_checked_once() {
            use crate::secret_source::SignedOut::DeviceRemoved;
            for (removed, conflict, expected) in [
                (true, false, Some(DeviceRemoved)),
                (false, false, None),
                (true, true, Some(DeviceRemoved)),
                (false, true, None),
            ] {
                let device = Arc::new(DeviceKeypair::generate().unwrap());
                let token = token(&device, ACCOUNT, TOKEN_ID);
                let mut steps = self_removal(&device, "retiring");
                if conflict {
                    let answer = steps.pop().unwrap();
                    steps.push(answer.refusal(409, "removal_conflict"));
                }
                steps.push(if removed {
                    renewal_challenge(token).refusal(401, "device_removed")
                } else {
                    renewal_challenge(token)
                });
                let server = Server::new(steps);
                let h = harness_with_device(&server.url, Some(ed25519_hex(6)), device);
                sign_in(&h, token);
                let store = h.context.secrets.store();
                store
                    .record_machine_id(&subc_protocol::MachineId::from_bytes([0x11; 16]))
                    .unwrap();
                assert_eq!(remove_this_computer(&h).await["state"], "retiring");
                assert!(store.rdv_tombstones(h.device.public()).unwrap().is_empty());
                let request = json!({"method":crate::computers_read::OPERATION,"params":{}});
                let engram = Principal::Reserved {
                    module_id: "engram".into(),
                };
                let reply = crate::computers_read::handle_value(
                    store,
                    Some(&h.device),
                    Some(&engram),
                    &request,
                    |_| None,
                    None,
                )
                .await;
                let subc_client_rs::HandlerOutcome::Response(bytes) = reply else {
                    panic!("expected a computers_read reply: {reply:?}");
                };
                assert_eq!(
                    serde_json::from_slice::<Value>(&bytes).unwrap()["removed"],
                    json!([])
                );
                assert_eq!(signed_out(&h), expected);
                assert_eq!(h.context.secrets.token().is_ok(), !removed);
                assert_eq!(server.finish(), 3);
            }
        }

        /// The computer was off when it was removed, so the join is its first contact. A
        /// deleted account ends the same way, with its own reason.
        #[tokio::test]
        async fn joining_finds_out_that_the_old_sign_in_is_over() {
            use crate::secret_source::SignedOut;
            for (status, code, expected) in [
                (401, "device_removed", SignedOut::DeviceRemoved),
                (403, "account_deleted", SignedOut::AccountDeleted),
            ] {
                let device = Arc::new(DeviceKeypair::generate().unwrap());
                let token = token(&device, ACCOUNT, TOKEN_ID);
                let server = Server::new(vec![renewal_challenge(token).refusal(status, code)]);
                let h = harness_with_device(&server.url, Some(ed25519_hex(6)), device);
                sign_in(&h, token);
                let peer = DeviceKeypair::generate().unwrap().public();
                let trust =
                    crate::roster::RosterEntry::local(crate::roster::LocalTrust::Verified, 1);
                let store = h.context.secrets.store();
                store.roster_upsert(peer, trust.clone()).unwrap();

                call(&h, MATERIAL, material_params()).await.expect(code);
                assert_eq!(signed_out(&h), Some(expected), "{code}");
                assert!(!h._dir.credential().exists(), "{code}");
                assert_eq!(
                    store
                        .enrollment_field("removed_from_account")
                        .unwrap()
                        .is_some(),
                    expected == SignedOut::DeviceRemoved,
                    "only a removal may be recorded as one: {code}"
                );
                assert_eq!(
                    store.outside_shared_permissions().unwrap(),
                    expected == SignedOut::DeviceRemoved,
                    "{code}"
                );
                assert_eq!(
                    store.roster_entry(peer).unwrap(),
                    Some(trust),
                    "a sign-out keeps the paired devices: {code}"
                );
                assert_eq!(server.finish(), 1, "{code}");
            }
        }

        #[tokio::test]
        async fn a_member_and_a_replaced_token_stay_joined() {
            for refusal in [None, Some("revoked"), Some("auth_failed")] {
                let device = Arc::new(DeviceKeypair::generate().unwrap());
                let token = token(&device, ACCOUNT, TOKEN_ID);
                let step = renewal_challenge(token);
                let server = Server::new(vec![match refusal {
                    Some(code) => step.refusal(401, code),
                    None => step,
                }]);
                let h = harness_with_device(&server.url, Some(ed25519_hex(6)), device);
                sign_in(&h, token);
                let (code, reply) = call(&h, MATERIAL, material_params()).await.unwrap_err();
                assert_eq!(code, REFUSED);
                assert_eq!(
                    reply["detail"],
                    json!({"reason": "already_joined", "account_id": ACCOUNT})
                );
                assert_eq!(
                    reply["message"],
                    "this computer has already joined an account"
                );
                assert_eq!(h.context.secrets.token().unwrap(), token, "{refusal:?}");
                assert_eq!(server.finish(), 1);
            }
        }

        #[tokio::test]
        async fn a_service_that_does_not_answer_leaves_the_join_to_be_tried_again() {
            // The second listener accepts a connection and never answers.
            let silent = TcpListener::bind("127.0.0.1:0").unwrap();
            let silent_url = format!("http://{}/", silent.local_addr().unwrap());
            for url in ["http://127.0.0.1:9", &silent_url] {
                let h = harness(url, Some(ed25519_hex(6)));
                let token = token(&h.device, ACCOUNT, TOKEN_ID);
                sign_in(&h, token);
                let (code, _) = tokio::time::timeout(
                    Duration::from_secs(25),
                    call(&h, MATERIAL, material_params()),
                )
                .await
                .expect("the check must give up before the HTTP client does")
                .unwrap_err();
                assert_eq!(code, "fed_target_unavailable");
                assert_eq!(h.context.secrets.token().unwrap(), token);
                assert_eq!(signed_out(&h), None);
            }
        }

        /// The token's own expiry decides nothing: the service answers for the device, and
        /// a refusal it never gives there leaves the question open.
        #[tokio::test]
        async fn an_expired_token_is_judged_by_the_service_alone() {
            for (refusal, expected, reason) in [
                (
                    None,
                    REFUSED,
                    json!({"reason": "already_joined", "account_id": ACCOUNT}),
                ),
                (
                    Some("device_token_expired"),
                    "fed_target_unavailable",
                    Value::Null,
                ),
            ] {
                let device = Arc::new(DeviceKeypair::generate().unwrap());
                let claims = json!({
                    "account_id": ACCOUNT, "x25519_pubkey_hex": device.public().to_hex(),
                    "token_id": TOKEN_ID, "token_version": "1", "expires_at_ms": "1",
                });
                let token: &'static str = Box::leak(
                    format!(
                        "{}.seal",
                        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
                    )
                    .into_boxed_str(),
                );
                let step = renewal_challenge(token);
                let server = Server::new(vec![match refusal {
                    Some(code) => step.refusal(401, code),
                    None => step,
                }]);
                let h = harness_with_device(&server.url, Some(ed25519_hex(6)), device);
                sign_in(&h, token);
                let (code, reply) = call(&h, MATERIAL, material_params()).await.unwrap_err();
                assert_eq!(code, expected);
                assert_eq!(reply["detail"], reason);
                assert_eq!(h.context.secrets.token().unwrap(), token);
                assert_eq!(signed_out(&h), None);
                assert_eq!(server.finish(), 1);
            }
        }

        fn ready_pair(device: &DeviceKeypair, machine: &str) -> EnrollmentView {
            let mut view = pair_view(device, machine, "active");
            view.state_version = "2".into();
            view.access_ready = false;
            view
        }

        /// One status round that collects the credential, signed by `key`.
        fn collect(
            device: &DeviceKeypair,
            machine: &str,
            token: &str,
            key: &AccountSigningKeyPair,
        ) -> Vec<Step> {
            let ready = ready_pair(device, machine);
            let credential = ActiveEnrollment {
                enrollment_id: ID.into(),
                device_token: token.into(),
                token_expires_at_ms: DecimalString::from(2000000000000),
                account_signing_key: key.pin(),
                registry_snapshot: enrollment_snapshot(key),
            };
            vec![
                Step::get(&path(""), status(&ready)),
                Step::post(&path("/proof/challenge"), p_challenge(&ready, "collect")),
                Step::post(&path("/collect"), EnrollmentSuccess::Active(credential)),
            ]
        }

        async fn accept(
            h: &Harness,
            params: Value,
            answer: Result<(), subc_client_rs::OperatorConfirmError>,
        ) -> (subc_client_rs::HandlerOutcome, bool) {
            let asked = std::cell::Cell::new(false);
            let outcome = crate::pair_join::accept_new_key(
                Some(h.context.clone()),
                Some(&Principal::Direct),
                &json!({ "params": params }),
                |prompt| {
                    asked.set(true);
                    assert!(
                        prompt.english().chars().count()
                            <= crate::trust_confirmation::MAX_PROMPT_CHARS
                    );
                    async move { answer }
                },
            )
            .await;
            (outcome, asked.get())
        }

        fn replied(outcome: subc_client_rs::HandlerOutcome) -> Value {
            match outcome {
                subc_client_rs::HandlerOutcome::Response(bytes) => {
                    serde_json::from_slice(&bytes).unwrap()
                }
                other => panic!("unexpected outcome {other:?}"),
            }
        }

        fn removed_with_saved_join(h: &Harness, machine: &str) {
            let old = token(&h.device, ACCOUNT, TOKEN_ID);
            sign_in(h, old);
            assert!(h.context.secrets.sign_out_removed_computer(old, None));
            seed_pending(h, machine);
        }

        /// The account can be joined again with the key it had. Its sign-in ends the record.
        #[tokio::test]
        async fn the_same_account_is_joined_again_with_its_known_key() {
            let machine = ed25519_hex(6);
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let key = AccountSigningKeyPair::from_seed("account-key", [7; 32]);
            let new = token(&device, ACCOUNT, "01ARZ3NDEKTSV4RRFFQ69G5FB5");
            let server = Server::new(collect(&device, &machine, new, &key));
            let h = harness_with_device(&server.url, Some(machine.clone()), device);
            removed_with_saved_join(&h, &machine);
            assert_eq!(
                call(&h, STATUS, json!({})).await.unwrap(),
                json!({"state": "active", "enrollment_id": ID, "account": ACCOUNT})
            );
            assert_eq!(h.context.secrets.token().unwrap(), new);
            assert_eq!(signed_out(&h), None);
            let store = h.context.secrets.store();
            assert!(!store.outside_shared_permissions().unwrap());
            assert_eq!(server.finish(), 3);
        }

        /// The cloud hands out a sign-in only after the approval, so a join can't be stopped by
        /// then. If this computer refuses that sign-in, only a removal helps.
        #[tokio::test]
        async fn a_sign_in_that_is_refused_here_sends_the_person_to_another_device() {
            let machine = ed25519_hex(6);
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let other_account = token(&device, "01ARZ3NDEKTSV4RRFFQ69G5FB1", TOKEN_ID);
            let key = AccountSigningKeyPair::from_seed("account-key", [7; 32]);
            let server = Server::new(collect(&device, &machine, other_account, &key));
            let h = harness_with_device(&server.url, Some(machine.clone()), device);
            seed_pending(&h, &machine);
            let (code, refusal) = call(&h, STATUS, json!({})).await.unwrap_err();
            assert_eq!(code, REFUSED);
            assert_eq!(
                refusal["detail"],
                json!({"reason": "mismatch", "enrollment_id": ID})
            );
            let message = refusal["message"].as_str().unwrap();
            assert!(
                message.ends_with(
                    "This computer is in your account already, so this join can't be stopped \
                     here. To end it, remove the computer from the account on another device of \
                     yours."
                ),
                "{message}"
            );
            assert_eq!(server.finish(), 3);
        }

        #[tokio::test]
        async fn a_changed_account_key_needs_the_persons_consent() {
            use subc_client_rs::OperatorConfirmError;

            let machine = ed25519_hex(6);
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let key = AccountSigningKeyPair::from_seed("reset-key", [8; 32]);
            let new = token(&device, ACCOUNT, "01ARZ3NDEKTSV4RRFFQ69G5FB5");
            let mut steps = collect(&device, &machine, new, &key);
            steps.extend(collect(&device, &machine, new, &key));
            steps.extend(collect(&device, &machine, new, &key));
            let server = Server::new(steps);
            let h = harness_with_device(&server.url, Some(machine.clone()), device);
            removed_with_saved_join(&h, &machine);
            let refused_for_key = |result: Result<Value, (String, Value)>| {
                let (code, refusal) = result.unwrap_err();
                assert_eq!(code, REFUSED);
                assert_eq!(
                    refusal,
                    json!({
                        "message": "The signing key of this account isn't the one that this computer knows. That never happens by itself. Don't sign in on this computer, and ask for help at cortexkit.io/support.",
                        "detail": {"reason": "account_key_mismatch", "enrollment_id": ID},
                    })
                );
            };
            refused_for_key(call(&h, STATUS, json!({})).await);

            let (declined, asked) =
                accept(&h, json!({}), Err(OperatorConfirmError::Declined)).await;
            assert!(asked);
            assert!(
                matches!(declined, subc_client_rs::HandlerOutcome::ErrorWithDetail { ref code, ref detail, .. } if code == "fed_operator_confirmation_refused" && detail["reason"] == "declined")
            );
            let (not_set_up, _) = accept(
                &h,
                json!({}),
                Err(OperatorConfirmError::PresenceSetupRequired),
            )
            .await;
            crate::trust_confirmation::test_support::assert_setup_required(
                &not_set_up,
                "No change was made.",
            );
            // Declining changed nothing: the key is still checked, and the join still waits.
            refused_for_key(call(&h, STATUS, json!({})).await);

            // Without a prompt on this computer, the person types yes in the terminal.
            let (typed, _) = accept(
                &h,
                json!({}),
                Err(OperatorConfirmError::PresenceUnsupportedPlatform),
            )
            .await;
            let subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. } = typed else {
                panic!("expected a typed confirmation")
            };
            assert_eq!(code, crate::trust_confirmation::TYPED_REQUIRED);
            let (accepted, _) = accept(
                &h,
                json!({"confirm": detail["confirm"]}),
                Err(OperatorConfirmError::PresenceUnsupportedPlatform),
            )
            .await;
            assert_eq!(
                replied(accepted),
                json!({"state": "active", "enrollment_id": ID, "account": ACCOUNT}),
                "accepting finishes the saved join"
            );
            assert_eq!(h.context.secrets.token().unwrap(), new);
            assert_eq!(server.finish(), 9);
        }

        #[tokio::test]
        async fn accepting_a_new_key_is_only_for_a_signed_out_computer() {
            let h = harness("http://127.0.0.1:9", Some(ed25519_hex(6)));
            let refusal = crate::pair_join::accept_new_key(
                Some(h.context.clone()),
                Some(&Principal::Unverified),
                &json!({}),
                |_| async { panic!("nobody may be asked for another caller") },
            )
            .await;
            assert!(
                matches!(refusal, subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_not_authorized")
            );

            let old = token(&h.device, ACCOUNT, TOKEN_ID);
            sign_in(&h, old);
            let (outcome, asked) = accept(&h, json!({}), Ok(())).await;
            assert!(!asked, "a signed-in computer has nothing to accept");
            let subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. } = outcome
            else {
                panic!("expected a refusal")
            };
            assert_eq!(code, REFUSED);
            assert_eq!(detail, json!({"reason": "already_joined"}));

            let secrets = &h.context.secrets;
            secrets.sign_out_removed_computer(old, None);
            // A saved join of another account doesn't concern the kept key.
            let mut other = seed_pending(&h, &ed25519_hex(6));
            other.enrollment.account = "01ARZ3NDEKTSV4RRFFQ69G5FB1".into();
            cortexkit_fed_client::enrollment::EnrollmentStore::write_pending(
                secrets.as_ref(),
                &serde_json::to_vec(&other).unwrap(),
            )
            .unwrap();
            let (_, asked) = accept(&h, json!({}), Ok(())).await;
            assert!(!asked);
            assert!(secrets.signed_out_key().unwrap().is_some());

            cortexkit_fed_client::enrollment::EnrollmentStore::delete_pending(secrets.as_ref())
                .unwrap();
            let (outcome, asked) = accept(&h, json!({}), Ok(())).await;
            assert!(asked);
            assert_eq!(replied(outcome), json!({"state": "none"}));
            assert_eq!(secrets.signed_out_key().unwrap(), None);
            assert_eq!(
                signed_out(&h),
                Some(crate::secret_source::SignedOut::DeviceRemoved),
                "only the key is given up"
            );
        }

        const SIGNIN_CONTEXT: &str = "context-of-the-sign-in";

        /// The token of a person's sign-in, as `ck account` hands it over.
        fn human(account: &str) -> &'static str {
            let claims = URL_SAFE_NO_PAD.encode(json!({ "account_id": account }).to_string());
            Box::leak(format!("head.{claims}.signature").into_boxed_str())
        }

        /// The same keys in every run, because the code to compare follows from them.
        fn fixed_device() -> Arc<DeviceKeypair> {
            let secret = [vec![1], vec![0xa5; 32], vec![0x5a; 32]].concat();
            Arc::new(DeviceKeypair::from_secret_bytes(&secret).unwrap())
        }

        fn enroll_params() -> Value {
            json!({"account_token": human(ACCOUNT), "signin_context": SIGNIN_CONTEXT})
        }

        fn enroll_challenge() -> Step {
            let eph = DeviceKeypair::generate().unwrap().public().to_hex();
            Step::post(
                "/v1/device/enroll/challenge",
                json!({"challenge_id": CHALLENGE, "nonce": NONCE,
                    "server_eph_x25519_pubkey": eph, "expires_at_ms": "2000000000000"}),
            )
            .bearer(Some(human(ACCOUNT)))
            .check(|request| {
                assert_eq!(request.body["signin_context"], SIGNIN_CONTEXT);
                assert_eq!(request.body["capabilities"], json!(["fed-serve"]));
                assert_eq!(request.body["platform"], std::env::consts::OS);
            })
        }

        fn enroll_answer(answer: impl serde::Serialize) -> Vec<Step> {
            vec![
                enroll_challenge(),
                Step::post("/v1/device/enroll", answer).bearer(Some(human(ACCOUNT))),
            ]
        }

        fn enroll_waits(device: &DeviceKeypair) -> Vec<Step> {
            enroll_answer(
                json!({"status": "pending", "enrollment": view(device, "pending"),
                "enrollment_token": "enrollment-secret", "retry_after_s": 60}),
            )
        }

        fn credential(token: &str, key: &AccountSigningKeyPair) -> EnrollmentSuccess {
            EnrollmentSuccess::Active(ActiveEnrollment {
                enrollment_id: ID.into(),
                device_token: token.into(),
                token_expires_at_ms: DecimalString::from(2000000000000),
                account_signing_key: key.pin(),
                registry_snapshot: enrollment_snapshot(key),
            })
        }

        /// The service lets the next status go out at once.
        fn time_passes(h: &Harness) {
            *crate::lock_poison::lock(&h.context.join_poll_floor) = None;
        }

        /// `ck account` enrolls only Connected Devices when the computer's account key works
        /// already. The cases are published as samples, so none of them holds a secret.
        #[tokio::test]
        async fn join_enroll_joins_only_connected_devices_and_status_and_cancel_go_on_from_it() {
            use cortexkit_fed_client::enrollment::EnrollmentStore;

            const NOWHERE: &str = "http://127.0.0.1:9";
            let machine = ed25519_hex(6);
            let key = AccountSigningKeyPair::from_seed("account-key", [7; 32]);
            let device = fixed_device();
            let new = token(&device, ACCOUNT, "01ARZ3NDEKTSV4RRFFQ69G5FB5");
            let computer =
                |url: &str| harness_with_device(url, Some(machine.clone()), device.clone());
            let shown = json!({"account_token": "<token of the sign-in>",
                "signin_context": "<context of the sign-in>"});
            let mut cases = Vec::new();
            let mut record =
                |name: &str, method: &str, params: Value, reply: Result<Value, (String, Value)>| {
                    let mut case =
                        json!({"name": name, "request": {"method": method, "params": params}});
                    match reply {
                        Ok(reply) => case["reply"] = reply,
                        Err((code, refusal)) => {
                            case["error"] = json!({"code": code, "message": refusal["message"]});
                            if !refusal["detail"].is_null() {
                                case["error"]["detail"] = refusal["detail"].clone();
                            }
                        }
                    }
                    let text = case.to_string();
                    for secret in [human(ACCOUNT), SIGNIN_CONTEXT, "enrollment-secret", new] {
                        assert!(!text.contains(secret), "{name} shows a secret");
                    }
                    cases.push(case);
                };

            // It waits, another device approves it, and the next status installs it.
            let ready = view(&device, "active");
            let mut steps = enroll_waits(&device);
            steps.extend([
                Step::get(&path(""), status(&ready)),
                Step::post(&path("/proof/challenge"), p_challenge(&ready, "collect")),
                Step::post(&path("/collect"), credential(new, &key)),
                renewal_challenge(new),
            ]);
            let server = Server::new(steps);
            let h = computer(&server.url);
            let reply = call(&h, ENROLL, enroll_params()).await;
            record("it_waits_for_approval", ENROLL, shown.clone(), reply);
            let saved = h.context.secrets.read_pending().unwrap().unwrap();
            let saved = String::from_utf8(saved).unwrap();
            assert!(!saved.contains(human(ACCOUNT)) && !saved.contains(SIGNIN_CONTEXT));
            let (code, _) = call(&h, crate::secret_ops::ENROLL, json!({"resume": true}))
                .await
                .unwrap_err();
            assert_eq!(
                code, "fed_operation_failed",
                "it's a join, not the person's enrollment"
            );
            let reply = call(&h, STATUS, json!({})).await;
            record("status_while_it_waits", STATUS, json!({}), reply);
            time_passes(&h);
            let reply = call(&h, STATUS, json!({})).await;
            record("status_after_the_approval", STATUS, json!({}), reply);
            assert_eq!(h.context.secrets.token().unwrap(), new);
            let reply = call(&h, STATUS, json!({})).await;
            record("status_once_it_has_joined", STATUS, json!({}), reply);
            let reply = call(&h, ENROLL, enroll_params()).await;
            record("this_computer_is_signed_in", ENROLL, shown.clone(), reply);
            assert_eq!(server.finish(), 6);

            // The first device of an account needs no approval.
            let server = Server::new(enroll_answer(credential(new, &key)));
            let h = computer(&server.url);
            let reply = call(&h, ENROLL, enroll_params()).await;
            record("it_joins_at_once", ENROLL, shown.clone(), reply);
            assert_eq!(h.context.secrets.token().unwrap(), new);
            assert_eq!(
                call(&h, STATUS, json!({})).await.unwrap()["state"],
                "active"
            );
            assert_eq!(server.finish(), 2);

            // An older service names no enrollment in its active reply. `ck account` refuses a
            // reply without an id, so the join has one all the same, and keeps it.
            let mut unnamed = serde_json::to_value(credential(new, &key)).unwrap();
            unnamed.as_object_mut().unwrap().remove("status");
            unnamed.as_object_mut().unwrap().remove("enrollment_id");
            let server = Server::new(enroll_answer(unnamed));
            let h = computer(&server.url);
            let reply = call(&h, ENROLL, enroll_params()).await.unwrap();
            assert_eq!(reply["state"], "active");
            let id = reply["enrollment_id"].as_str().unwrap();
            assert!(
                id.parse::<fed_core::rdv::device_approval::Ulid>().is_ok(),
                "{id:?}"
            );
            assert_eq!(call(&h, STATUS, json!({})).await.unwrap(), reply);
            // Not stored: the time in a stored id would count as the time of joining.
            let kept = h.context.secrets.read_pair_join_result().unwrap().unwrap();
            assert_eq!(kept.enrollment_id, "");
            assert_eq!(server.finish(), 2);

            // Another request waits already: one of its own, or one that a person started.
            let waiting = view(&device, "pending");
            let mut steps = enroll_waits(&device);
            steps.push(Step::get(&path(""), status(&waiting)));
            let server = Server::new(steps);
            let h = computer(&server.url);
            call(&h, ENROLL, enroll_params()).await.unwrap();
            let reply = call(&h, ENROLL, enroll_params()).await;
            record("it_waits_already", ENROLL, shown.clone(), reply);
            assert_eq!(server.finish(), 3);
            let server = Server::new(vec![Step::get(&path(""), status(&waiting))]);
            let h = computer(&server.url);
            seed_ordinary(&h);
            let reply = call(&h, ENROLL, enroll_params()).await;
            record("a_persons_own_request_waits", ENROLL, shown.clone(), reply);
            assert_eq!(server.finish(), 1);
            let h = computer(NOWHERE);
            call(&h, MATERIAL, material_params()).await.unwrap();
            let reply = call(&h, ENROLL, enroll_params()).await;
            record(
                "a_join_of_the_whole_computer_has_begun",
                ENROLL,
                shown.clone(),
                reply,
            );

            // It ends without a sign-in.
            let mut steps = enroll_waits(&device);
            steps.extend([
                Step::get(&path(""), status(&waiting)),
                Step::post(&path("/proof/challenge"), p_challenge(&waiting, "withdraw")),
                Step::post(
                    &path("/cancel"),
                    json!({"enrollment": view(&device, "cancelled")}),
                ),
            ]);
            let server = Server::new(steps);
            let h = computer(&server.url);
            call(&h, ENROLL, enroll_params()).await.unwrap();
            let only = json!({"enrollment_id": ID});
            let reply = call(&h, CANCEL, only.clone()).await;
            record("cancel", CANCEL, only, reply);
            assert!(h.context.secrets.read_pending().unwrap().is_none());
            let reply = call(&h, STATUS, json!({})).await;
            record("status_after_the_cancel", STATUS, json!({}), reply);
            assert_eq!(server.finish(), 5);
            let mut steps = enroll_waits(&device);
            steps.push(Step::get(&path(""), status(&view(&device, "cancelled"))));
            let server = Server::new(steps);
            let h = computer(&server.url);
            call(&h, ENROLL, enroll_params()).await.unwrap();
            time_passes(&h);
            let reply = call(&h, STATUS, json!({})).await;
            record(
                "status_after_another_device_refused_it",
                STATUS,
                json!({}),
                reply,
            );
            assert_eq!(server.finish(), 3);

            // The service refuses the sign-in, or asks to wait.
            for (name, status_code, refusal) in [
                ("the_account_is_full", 409, "enroll_limit"),
                ("the_service_is_busy", 503, "approval_unavailable"),
            ] {
                let server = Server::new(vec![enroll_challenge().refusal(status_code, refusal)]);
                let h = computer(&server.url);
                let reply = call(&h, ENROLL, enroll_params()).await;
                record(name, ENROLL, shown.clone(), reply);
                assert_eq!(server.finish(), 1);
            }

            // An account that is deleted, or waits for it, is refused at either request.
            for (status_code, refusal, tells) in [
                (409, "account_deletion_pending", "cancel the deletion"),
                (403, "account_deleted", "was deleted"),
            ] {
                for requests in [1, 2] {
                    let mut steps = enroll_answer(json!({}));
                    steps.truncate(requests);
                    let last = steps.pop().unwrap().refusal(status_code, refusal);
                    steps.push(last);
                    let server = Server::new(steps);
                    let h = computer(&server.url);
                    let (code, error) = call(&h, ENROLL, enroll_params()).await.unwrap_err();
                    assert_eq!(code, REFUSED);
                    assert_eq!(
                        error["detail"],
                        json!({"reason": "ended", "cloud_code": refusal, "http_status": status_code})
                    );
                    assert!(
                        error["message"].as_str().unwrap().contains(tells),
                        "{error}"
                    );
                    assert_eq!(server.finish(), requests);
                }
            }

            // This computer refuses what the service hands out, and nothing is installed.
            let reset = AccountSigningKeyPair::from_seed("reset-key", [8; 32]);
            let other = token(&device, "01ARZ3NDEKTSV4RRFFQ69G5FB1", TOKEN_ID);
            for (name, answer) in [
                ("the_account_has_another_key", credential(new, &reset)),
                ("the_sign_in_is_of_another_account", credential(other, &key)),
                ("the_accounts_key_is_not_proven", credential(new, &key)),
            ] {
                let server = Server::new(enroll_answer(answer));
                let mut h = computer(&server.url);
                match name {
                    "the_account_has_another_key" => half_a_sign_in(&h, Left::Account),
                    "the_accounts_key_is_not_proven" => {
                        Arc::get_mut(&mut h.context).unwrap().signing_keys =
                            Some(Arc::new(crate::signing_keys::tests::SampleKeys));
                    }
                    _ => {}
                }
                let reply = call(&h, ENROLL, enroll_params()).await;
                record(name, ENROLL, shown.clone(), reply);
                assert!(h.context.secrets.token().is_err());
                assert_eq!(server.finish(), 2);
            }

            // Malformed input. The reply never repeats what it was given.
            let h = computer(NOWHERE);
            let given = human(ACCOUNT);
            for bad in [
                json!({"account_token": given}),
                json!({"account_token": given, "signin_context": 7}),
                json!({"account_token": given, "signin_context": SIGNIN_CONTEXT, given: 1}),
                json!({"account_token": SIGNIN_CONTEXT, "signin_context": given}),
                json!({"account_token": given, "signin_context": ""}),
            ] {
                let (code, refusal) = call(&h, ENROLL, bad).await.unwrap_err();
                assert_eq!(code, REFUSED);
                assert_eq!(refusal["detail"], json!({"reason": "invalid_request"}));
                let text = refusal.to_string();
                assert!(
                    !text.contains(given) && !text.contains(SIGNIN_CONTEXT),
                    "{text}"
                );
            }
            let bad = json!({"account_token": "not a token", "signin_context": "context"});
            let reply = call(&h, ENROLL, bad.clone()).await;
            record("not_a_sign_in", ENROLL, bad, reply);
            let bad = json!({"account_token": "not a token"});
            let reply = call(&h, ENROLL, bad.clone()).await;
            record("malformed", ENROLL, bad, reply);

            let bytes = format!(
                "{}\n",
                serde_json::to_string_pretty(&json!({ "cases": cases })).unwrap()
            );
            if let Some(output) = std::env::var_os("JOIN_ENROLL_VECTOR_OUTPUT") {
                let output = PathBuf::from(output);
                fs::create_dir_all(&output).unwrap();
                fs::write(output.join("cases.json"), bytes).unwrap();
            } else {
                let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../test-vectors/join-enroll-v2/cases.json");
                assert_eq!(fs::read_to_string(published).unwrap(), bytes);
            }
        }

        /// A version from before `join enroll` ignores the mark and saves the request without it.
        /// Then it's the person's own enrollment, and nothing of the join is left behind.
        #[tokio::test]
        async fn a_join_whose_mark_an_older_version_dropped_is_finished_as_a_plain_enrollment() {
            use cortexkit_fed_client::enrollment::EnrollmentStore;

            let machine = ed25519_hex(6);
            let device = Arc::new(DeviceKeypair::generate().unwrap());
            let key = AccountSigningKeyPair::from_seed("account-key", [7; 32]);
            let new = token(&device, ACCOUNT, "01ARZ3NDEKTSV4RRFFQ69G5FB5");
            let ready = view(&device, "active");
            let mut steps = enroll_waits(&device);
            steps.extend([
                Step::get(&path(""), status(&ready)),
                Step::post(&path("/proof/challenge"), p_challenge(&ready, "collect")),
                Step::post(&path("/collect"), credential(new, &key)),
            ]);
            let server = Server::new(steps);
            let h = harness_with_device(&server.url, Some(machine), device);
            call(&h, ENROLL, enroll_params()).await.unwrap();
            let secrets = &h.context.secrets;
            let bytes = secrets.read_pending().unwrap().unwrap();
            let mut saved: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                saved.as_object_mut().unwrap().remove("join"),
                Some(json!(true))
            );
            secrets
                .write_pending(&serde_json::to_vec(&saved).unwrap())
                .unwrap();

            for operation in [STATUS, CANCEL] {
                let (code, refusal) = call(&h, operation, json!({})).await.unwrap_err();
                assert_eq!(code, REFUSED);
                assert_eq!(
                    refusal["detail"]["reason"], "already_waiting",
                    "{operation}"
                );
            }
            let finished = call(&h, crate::secret_ops::ENROLL, json!({"resume": true})).await;
            assert_eq!(finished.unwrap(), json!({"state": "active"}));
            assert_eq!(secrets.token().unwrap(), new);
            assert_eq!(
                call(&h, STATUS, json!({})).await.unwrap(),
                json!({"state": "none"})
            );
            assert!(secrets.uncertain_enrollment_keys().unwrap().is_empty());
            assert_eq!(server.finish(), 5);
        }

        #[test]
        fn refusal_reasons_are_the_documented_list() {
            use crate::pair_join::RefusalReason::*;
            let documentation = include_str!("../../../../docs/push-wire.md");
            for (reason, name) in [
                (AlreadyJoined, "already_joined"),
                (AlreadyWaiting, "already_waiting"),
                (NoMachineKey, "no_machine_key"),
                (NoMaterial, "no_material"),
                (Mismatch, "mismatch"),
                (InvalidRequest, "invalid_request"),
                (Ended, "ended"),
                (AccountKeyMismatch, "account_key_mismatch"),
                (AccountKeyUnproven, "account_key_unproven"),
                (AlreadyActive, "already_active"),
            ] {
                assert_eq!(json!(reason), name);
                assert!(
                    documentation.contains(&format!("| `{name}` |")),
                    "push-wire must list {name}"
                );
            }
        }
    }
}
