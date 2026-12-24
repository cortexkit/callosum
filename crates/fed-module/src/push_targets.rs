use super::{
    push_device_lookup_error, push_device_read_unavailable, push_submit, HandlerOutcome,
    PushDeviceReader, Value,
};
use fed_core::identity::PublicKey;
use fed_module::blocking::run_blocking;
use fed_module::runtime::{PushTarget, PushTargetRoster, RendezvousRuntime};
use fed_module::PUSH_TARGETS_READ_OPERATION;
use futures_util::{stream, StreamExt};
use std::collections::BTreeSet;
use std::future::Future;
use subc_protocol::Principal;

const LOOKUP_CONCURRENCY: usize = 4;
const PUSH_TARGETS_ROSTER_LOOKUP: &str = "push targets roster lookup";

fn validate_request(value: &Value) -> Result<(), HandlerOutcome> {
    let error = if value["method"] != PUSH_TARGETS_READ_OPERATION {
        Some("method must be callosum.push_targets_read")
    } else {
        match value["params"].as_object() {
            None => Some("params must be an object"),
            Some(params) if !params.is_empty() => Some("params must be empty"),
            Some(_) => None,
        }
    };
    match error {
        Some(message) => Err(HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: message.into(),
        }),
        None => Ok(()),
    }
}

pub(super) async fn handle_value(
    reader: Option<&PushDeviceReader>,
    runtime: Option<&std::sync::Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) = validate_request(value) {
        return refusal;
    }
    if let Err(refusal) = push_submit::authorize_caller(caller, PUSH_TARGETS_READ_OPERATION) {
        return refusal;
    }
    let Some(runtime) = runtime.cloned() else {
        return HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "peer runtimes are not ready yet".into(),
        };
    };
    roster_targets_reply(reader, move || runtime.push_targets_read()).await
}

async fn roster_targets_reply<E: Send + 'static>(
    reader: Option<&PushDeviceReader>,
    lookup: impl Fn() -> Result<PushTargetRoster, E> + Clone + Send + 'static,
) -> HandlerOutcome {
    let PushTargetRoster { targets, complete } = match read_roster(lookup.clone()).await {
        Ok(roster) => roster,
        Err(error) => return error,
    };
    let replies = lookup_target_replies(reader, targets).await;
    if replies.is_empty() {
        return build_reply([], complete);
    }
    // The hosted lookup can finish after a local unpair. Recheck the roster
    // and tombstones before publishing any result from the original fan-out.
    let current = match read_roster(lookup).await {
        Ok(current) => current,
        Err(error) => return error,
    };
    let current_keys: BTreeSet<_> = current
        .targets
        .into_iter()
        .map(|target| target.public_key)
        .collect();
    build_reply(
        replies
            .into_iter()
            .filter(|(target, _)| current_keys.contains(&target.public_key)),
        complete && current.complete,
    )
}

/// A panicked roster lookup gets the same refusal as a store error.
async fn read_roster<E: Send + 'static>(
    lookup: impl FnOnce() -> Result<PushTargetRoster, E> + Send + 'static,
) -> Result<PushTargetRoster, HandlerOutcome> {
    match run_blocking(PUSH_TARGETS_ROSTER_LOOKUP, lookup).await {
        Ok(Ok(targets)) => Ok(targets),
        Ok(Err(_)) | Err(_) => Err(HandlerOutcome::Error {
            code: "fed_target_unavailable".into(),
            message: "could not read push target roster".into(),
        }),
    }
}

type TargetReply = (PushTarget, Result<Vec<u8>, HandlerOutcome>);

async fn lookup_target_replies(
    reader: Option<&PushDeviceReader>,
    targets: Vec<PushTarget>,
) -> Vec<TargetReply> {
    if targets.is_empty() {
        return Vec::new();
    }
    let credential = match reader {
        Some(reader) => match reader.credential().await {
            Ok(credential) => Some((reader, credential.device_token)),
            Err(error) => {
                let _ = push_device_lookup_error(error);
                None
            }
        },
        None => None,
    };
    let Some((reader, bearer)) = credential else {
        return targets
            .into_iter()
            .map(|target| (target, Err(push_device_read_unavailable())))
            .collect();
    };
    let bearer = bearer.as_str();
    // Keep the entire batch in the account selected before the fan-out, even
    // if the local credential changes while requests are in flight.
    lookup_targets_with(targets, |key| async move {
        reader
            .read_with_bearer(&key.to_hex(), bearer)
            .await
            .map_err(push_device_lookup_error)
    })
    .await
}

async fn lookup_targets_with<F>(
    targets: Vec<PushTarget>,
    read: impl Fn(PublicKey) -> F,
) -> Vec<TargetReply>
where
    F: Future<Output = Result<Vec<u8>, HandlerOutcome>>,
{
    let mut replies = stream::iter(targets.into_iter().enumerate())
        .map(|(index, target)| {
            let reply = read(target.public_key);
            async move { (index, (target, reply.await)) }
        })
        .buffer_unordered(LOOKUP_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    // Replies follow roster order, but a completed lookup frees its slot immediately.
    replies.sort_unstable_by_key(|(index, _)| *index);
    replies.into_iter().map(|(_, reply)| reply).collect()
}

fn build_reply(replies: impl IntoIterator<Item = TargetReply>, complete: bool) -> HandlerOutcome {
    let mut body = b"{\"targets\":[".to_vec();
    for (index, (target, reply)) in replies.into_iter().enumerate() {
        if index != 0 {
            body.push(b',');
        }
        let mut entry = serde_json::json!({
            "fingerprint": target.public_key.fingerprint(),
            "name": target.name,
            "device_class": "phone",
            "target_x25519_pubkey_hex": target.public_key.to_hex(),
        });
        match reply {
            Ok(push) => {
                let mut bytes = serde_json::to_vec(&entry).unwrap();
                bytes.pop();
                body.extend_from_slice(&bytes);
                // Preserve the validated worker JSON, including unknown fields and spacing.
                body.extend_from_slice(b",\"push\":");
                body.extend_from_slice(&push);
                body.push(b'}');
            }
            Err(HandlerOutcome::Error { code, message }) => {
                entry["error"] = serde_json::json!({"code": code, "message": message});
                body.extend_from_slice(&serde_json::to_vec(&entry).unwrap());
            }
            Err(_) => unreachable!("push device lookup only returns typed errors"),
        }
    }
    body.extend_from_slice(if complete {
        b"],\"complete\":true}"
    } else {
        b"],\"complete\":false}"
    });
    HandlerOutcome::Response(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        read_push_device,
        tests::{response_value, temp_dir, test_push_device_reader, test_secret_source},
    };
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::{mpsc, Semaphore},
    };

    fn request() -> Value {
        json!({"method": PUSH_TARGETS_READ_OPERATION, "params": {}})
    }

    fn caller() -> Principal {
        Principal::Reserved {
            module_id: "prefrontal".into(),
        }
    }

    fn target(byte: u8, name: &str) -> PushTarget {
        PushTarget {
            public_key: PublicKey::from_hex(&hex::encode([byte; 32])).unwrap(),
            name: name.into(),
        }
    }

    fn ready() -> Vec<u8> {
        format!(r#"{{ "state": "ready", "push_seal_pubkey": "{}", "routes": [{{"environment":"sandbox","platform_token":"{}"}}] }}"#, "e1".repeat(32), "d2".repeat(32)).into_bytes()
    }

    async fn lookup_targets(
        reader: Option<&PushDeviceReader>,
        targets: Vec<PushTarget>,
    ) -> HandlerOutcome {
        build_reply(lookup_target_replies(reader, targets).await, true)
    }

    fn refusal(outcome: HandlerOutcome) -> Value {
        match outcome {
            HandlerOutcome::Error { code, message } => json!({"code":code,"message":message}),
            other => panic!("expected typed refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn push_targets_refuses_nonempty_params_and_non_prefrontal_callers() {
        for params in [
            json!({"extra":1}),
            json!({"target_x25519_pubkey_hex":"12".repeat(32)}),
            json!(null),
            json!([]),
        ] {
            let value = json!({"method":PUSH_TARGETS_READ_OPERATION,"params":params});
            assert_eq!(
                refusal(handle_value(None, None, Some(&caller()), &value).await)["code"],
                "fed_bad_request"
            );
        }
        for principal in [
            None,
            Some(Principal::Direct),
            Some(Principal::Unverified),
            Some(Principal::Reserved {
                module_id: "insula".into(),
            }),
        ] {
            let mut value = request();
            value["principal"] = json!({"reserved":"prefrontal"});
            assert_eq!(
                refusal(handle_value(None, None, principal.as_ref(), &value).await)["code"],
                "fed_not_authorized",
                "only prefrontal may discover push targets"
            );
        }
        assert_eq!(
            refusal(handle_value(None, None, Some(&caller()), &request()).await)["code"],
            "fed_not_ready"
        );
    }

    /// A panic inside the roster lookup's blocking closure gets the same
    /// `fed_target_unavailable` refusal as a store error, instead of
    /// panicking the management handler. The unarmed lookup first shows the
    /// reply is normally built from the roster, so the panic is what changed
    /// the answer.
    #[tokio::test]
    async fn panicked_roster_lookup_answers_target_unavailable() {
        use fed_module::blocking::fault;
        let lookup = || {
            Ok::<_, ()>(PushTargetRoster {
                targets: vec![],
                complete: true,
            })
        };
        let targets = response_value(roster_targets_reply(None, lookup).await);
        assert_eq!(targets, json!({"targets": [], "complete": true}));

        fault::arm_panic(PUSH_TARGETS_ROSTER_LOOKUP);
        let refused = refusal(roster_targets_reply(None, lookup).await);
        assert_eq!(refused["code"], "fed_target_unavailable");
        assert_eq!(fault::pending(PUSH_TARGETS_ROSTER_LOOKUP), 0);
    }

    async fn worker(
        replies: Vec<(PushTarget, &'static str, Vec<u8>)>,
        gate: Option<Arc<Semaphore>>,
    ) -> (
        String,
        mpsc::UnboundedReceiver<String>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let maximum_task = Arc::clone(&maximum);
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            let replies = Arc::new(replies);
            for _ in 0..replies.len() {
                let (mut stream, _) = listener.accept().await.unwrap();
                let replies = Arc::clone(&replies);
                let active = Arc::clone(&active);
                let maximum = Arc::clone(&maximum_task);
                let tx = tx.clone();
                let gate = gate.clone();
                tasks.spawn(async move {
                    let mut headers = Vec::new();
                    while !headers.windows(4).any(|w| w == b"\r\n\r\n") {
                        let mut chunk = [0;1024];
                        let n = stream.read(&mut chunk).await.unwrap();
                        assert!(n > 0);
                        headers.extend_from_slice(&chunk[..n]);
                    }
                    let headers = String::from_utf8(headers).unwrap();
                    assert!(headers.to_ascii_lowercase().contains("authorization: bearer test-device-bearer\r\n"));
                    let (_, status, body) = replies.iter().find(|(target, _, _)| headers.starts_with(&format!("GET /v1/push/device/{} HTTP/1.1\r\n", target.public_key.to_hex()))).expect("worker received expected target");
                    maximum.fetch_max(active.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    tx.send(headers).unwrap();
                    if let Some(gate) = gate {
                        gate.acquire().await.unwrap().forget();
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                    stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
                    stream.write_all(body).await.unwrap();
                });
            }
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        });
        (format!("ws://{address}"), rx, maximum, task)
    }

    #[tokio::test]
    async fn malformed_hosted_push_device_reply_is_a_target_item_error() {
        let root = temp_dir("push-targets-invalid-ready");
        let phone = target(0x21, "handset");
        let (url, _events, _, task) = worker(
            vec![(phone.clone(), "200 OK", br#"{"state":"ready"}"#.to_vec())],
            None,
        )
        .await;
        let reader = test_push_device_reader(&url, &root);
        let value = response_value(lookup_targets(Some(&reader), vec![phone]).await);
        assert_eq!(
            value["targets"][0]["error"],
            json!({
                "code":"fed_target_unavailable", "message":"could not read push device state"
            })
        );
        assert!(value["targets"][0].get("push").is_none());
        task.await.unwrap();
        drop(reader);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn push_targets_worker_failure_is_isolated_and_success_is_verbatim() {
        let root = temp_dir("push-targets-isolation");
        let failed = target(0x21, "offline handset");
        let good = target(0x32, "ready handset");
        let raw = ready();
        let (url, _events, _, task) = worker(
            vec![
                (failed.clone(), "503 Unavailable", b"ignored".to_vec()),
                (good.clone(), "200 OK", raw.clone()),
            ],
            None,
        )
        .await;
        let reader = test_push_device_reader(&url, &root);
        let outcome = lookup_targets(Some(&reader), vec![failed.clone(), good.clone()]).await;
        let HandlerOutcome::Response(bytes) = outcome else {
            panic!("one worker failure must not fail the whole reply: {outcome:?}")
        };
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["targets"].as_array().unwrap().len(), 2);
        assert_eq!(
            value["targets"][0]["fingerprint"],
            failed.public_key.fingerprint()
        );
        assert_eq!(
            value["targets"][0]["error"],
            json!({"code":"fed_target_unavailable","message":"could not read push device state"})
        );
        assert!(value["targets"][0].get("push").is_none());
        assert_eq!(
            value["targets"][1]["target_x25519_pubkey_hex"],
            good.public_key.to_hex()
        );
        assert_eq!(
            value["targets"][1]["push"],
            serde_json::from_slice::<Value>(&raw).unwrap()
        );
        assert!(bytes.windows(raw.len()).any(|window| window == raw));
        task.await.unwrap();
        drop(reader);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn push_targets_reuse_a_free_slot_while_the_first_lookup_is_blocked() {
        let mut targets: Vec<_> = (1..=5).map(|n| target(n, &format!("phone-{n}"))).collect();
        targets.sort_by_key(|target| target.public_key.fingerprint());
        let keys: Vec<_> = targets.iter().map(|target| target.public_key).collect();
        let first = keys[0];
        let started = std::cell::RefCell::new(Vec::new());
        let release_first = tokio::sync::Notify::new();
        let lookup = lookup_targets_with(targets, |key| {
            let started = &started;
            let release_first = &release_first;
            async move {
                started.borrow_mut().push(key);
                if key == first {
                    release_first.notified().await;
                }
                Ok(br#"{"state":"no_route"}"#.to_vec())
            }
        });
        tokio::pin!(lookup);
        assert!(futures_util::poll!(&mut lookup).is_pending());
        assert!(
            started.borrow().contains(&keys[4]),
            "the fifth lookup must start before the first finishes"
        );
        release_first.notify_one();
        let reply = response_value(build_reply(lookup.await, true));
        assert_eq!(
            reply["targets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|target| target["fingerprint"].as_str().unwrap())
                .collect::<Vec<_>>(),
            keys.iter().map(PublicKey::fingerprint).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn push_targets_lookups_are_concurrent_bounded_and_ordered() {
        let root = temp_dir("push-targets-concurrency");
        let mut targets: Vec<_> = (1..=9).map(|n| target(n, &format!("phone-{n}"))).collect();
        targets.sort_by_key(|t| t.public_key.fingerprint());
        let gate = Arc::new(Semaphore::new(0));
        let (url, mut events, maximum, task) = worker(
            targets
                .iter()
                .map(|t| (t.clone(), "200 OK", b"{\"state\":\"no_route\"}".to_vec()))
                .collect(),
            Some(Arc::clone(&gate)),
        )
        .await;
        let reader = test_push_device_reader(&url, &root);
        let expected: Vec<_> = targets.iter().map(|t| t.public_key.fingerprint()).collect();
        let lookup = tokio::spawn(async move { lookup_targets(Some(&reader), targets).await });
        for _ in 0..4 {
            tokio::time::timeout(std::time::Duration::from_secs(30), events.recv())
                .await
                .expect("four lookups must run concurrently")
                .unwrap();
        }
        assert!(events.try_recv().is_err());
        gate.add_permits(9);
        let value = response_value(lookup.await.unwrap());
        assert_eq!(maximum.load(Ordering::SeqCst), 4);
        assert_eq!(
            value["targets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["fingerprint"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected
        );
        task.await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn push_targets_uses_one_bearer_across_lookup_waves() {
        let root = temp_dir("push-targets-bearer-wave");
        let phones: Vec<_> = (1..=5).map(|id| target(id, "handset")).collect();
        let gate = Arc::new(Semaphore::new(0));
        let (url, mut events, _, worker) = worker(
            phones
                .iter()
                .map(|phone| (phone.clone(), "200 OK", ready()))
                .collect(),
            Some(Arc::clone(&gate)),
        )
        .await;
        let reader = test_push_device_reader(&url, &root);
        let secrets = reader.secrets.clone();
        let loads = reader.credential_loads.clone();
        let lookup = tokio::spawn(async move { lookup_targets(Some(&reader), phones).await });
        for _ in 0..4 {
            tokio::time::timeout(std::time::Duration::from_secs(30), events.recv())
                .await
                .expect("first wave did not reach the worker")
                .unwrap();
        }
        assert!(secrets
            .renew_token("test-device-bearer", "next-bearer".into())
            .unwrap());
        gate.add_permits(5);
        let value = response_value(lookup.await.unwrap());
        let entries = value["targets"].as_array().unwrap();
        assert_eq!(entries.len(), 5);
        assert!(
            entries
                .iter()
                .all(|entry| entry["push"]["state"] == "ready"),
            "all five lookups should use the first wave's bearer: {value}"
        );
        worker.await.unwrap();
        assert_eq!(loads.load(Ordering::Relaxed), 1);
        // `secrets` keeps the store open, and Windows refuses to delete an
        // open database file.
        drop(secrets);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn push_targets_missing_bearer_loads_once_and_errors_each_phone() {
        let root = temp_dir("push-targets-no-credential");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/ws", listener.local_addr().unwrap());
        let reader =
            PushDeviceReader::from_control_url(&url, test_secret_source(&root.join("absent.json")))
                .unwrap();
        let targets = vec![target(0x21, "first"), target(0x32, "second")];
        let result = response_value(lookup_targets(Some(&reader), targets).await);
        assert_eq!(result["targets"].as_array().unwrap().len(), 2);
        for entry in result["targets"].as_array().unwrap() {
            assert_eq!(entry["error"]["code"], "fed_target_unavailable");
            assert!(entry.get("push").is_none());
        }
        assert_eq!(reader.credential_loads.load(Ordering::Relaxed), 1);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(reader);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn push_targets_worker_is_read_on_every_call() {
        let root = temp_dir("push-targets-no-cache");
        let phone = target(0x64, "fresh lookup handset");
        let (url, mut events, _, task) = worker(
            vec![
                (phone.clone(), "200 OK", ready()),
                (phone.clone(), "200 OK", ready()),
            ],
            None,
        )
        .await;
        let reader = test_push_device_reader(&url, &root);
        for _ in 0..2 {
            let value = response_value(lookup_targets(Some(&reader), vec![phone.clone()]).await);
            assert_eq!(value["targets"][0]["push"]["state"], "ready");
        }
        tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .expect("each discovery call must read the worker")
            .unwrap();
        assert!(events.recv().await.is_some());
        assert!(events.recv().await.is_some());
        drop(reader);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn push_targets_drops_phone_removed_during_lookup() {
        check_phone_dropped_during_lookup(true).await;
    }

    #[tokio::test]
    async fn push_targets_is_incomplete_when_only_the_second_read_cannot_clear_a_phone() {
        check_phone_dropped_during_lookup(false).await;
    }

    async fn check_phone_dropped_during_lookup(second_complete: bool) {
        let root = temp_dir("push-targets-unpair-in-flight");
        let unpaired = target(0x21, "unpaired handset");
        let paired = target(0x32, "paired handset");
        let gate = Arc::new(Semaphore::new(0));
        let (url, mut events, _, worker) = worker(
            vec![
                (unpaired.clone(), "200 OK", ready()),
                (paired.clone(), "200 OK", ready()),
            ],
            Some(Arc::clone(&gate)),
        )
        .await;
        let reader = test_push_device_reader(&url, &root);
        let roster = Arc::new(std::sync::Mutex::new(PushTargetRoster {
            targets: vec![unpaired, paired.clone()],
            complete: true,
        }));
        let lookup = tokio::spawn({
            let roster = roster.clone();
            async move {
                roster_targets_reply(Some(&reader), move || {
                    let roster = roster.lock().unwrap();
                    Ok::<_, ()>(PushTargetRoster {
                        targets: roster.targets.clone(),
                        complete: roster.complete,
                    })
                })
                .await
            }
        });
        for _ in 0..2 {
            tokio::time::timeout(std::time::Duration::from_secs(30), events.recv())
                .await
                .expect("both lookups must be waiting on the hosted worker")
                .unwrap();
        }
        *roster.lock().unwrap() = PushTargetRoster {
            targets: vec![paired.clone()],
            complete: second_complete,
        };
        gate.add_permits(2);
        let value = response_value(lookup.await.unwrap());
        let targets = value["targets"].as_array().unwrap();
        assert_eq!(
            targets.len(),
            1,
            "a ready hosted route does not restore local pairing: {value}"
        );
        assert_eq!(targets[0]["fingerprint"], paired.public_key.fingerprint());
        assert_eq!(value["complete"], second_complete);
        worker.await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn push_targets_v2_generated_vectors_match() {
        let raw = ready();
        crate::validate_push_device_reply(&raw).unwrap();
        let mut replies = vec![
            (target(0x31, "fixture-ready-phone"), Ok(raw)),
            (
                target(0x42, "fixture-no-route-phone"),
                Ok(b"{\"state\":\"no_route\"}".to_vec()),
            ),
            (
                target(0x53, "fixture-unavailable-phone"),
                read_push_device(None, &"53".repeat(32)).await,
            ),
        ];
        replies.sort_by_key(|(target, _)| target.public_key.fingerprint());
        let mixed = response_value(build_reply(replies, true));
        let mut partial = Vec::new();
        for targets in [vec![target(0x31, "fixture-ready-phone")], vec![]] {
            let reads = Arc::new(AtomicUsize::new(0));
            partial.push(response_value(
                roster_targets_reply(None, move || {
                    Ok::<_, ()>(PushTargetRoster {
                        targets: targets.clone(),
                        // A complete second read cannot tell the sender whether a
                        // phone omitted in the first read is gone.
                        complete: reads.fetch_add(1, Ordering::Relaxed) != 0,
                    })
                })
                .await,
            ));
        }
        assert_eq!(partial[0]["complete"], false);
        assert_eq!(partial[0]["targets"].as_array().unwrap().len(), 1);
        assert_eq!(partial[1], json!({"targets": [], "complete": false}));
        let mut bad_params = request();
        bad_params["params"] = json!({"unexpected":true});
        let retired = Principal::Reserved {
            module_id: "prefrontal-core".into(),
        };
        assert!(super::super::push_submit::authorize_caller(
            Some(&caller()),
            PUSH_TARGETS_READ_OPERATION
        )
        .is_ok());
        let value = json!({
            "cases":[
                {"name":"ready-no-route-and-error", "request":request(), "caller":"reserved:prefrontal", "reply":mixed},
                {"name":"empty-roster", "request":request(), "caller":"reserved:prefrontal", "reply":response_value(build_reply([], true))},
                {"name":"one-tombstone-state-unreadable", "request":request(), "caller":"reserved:prefrontal", "reply":partial[0]},
                {"name":"all-tombstone-states-unreadable", "request":request(), "caller":"reserved:prefrontal", "reply":partial[1]},
                {"name":"nonempty-params", "request":bad_params, "caller":"reserved:prefrontal", "refusal":refusal(handle_value(None, None, Some(&caller()), &bad_params).await)},
                {"name":"wrong-caller", "request":request(), "caller":"direct", "refusal":refusal(handle_value(None, None, Some(&Principal::Direct), &request()).await)},
                {"name":"retired-caller", "request":request(), "caller":"reserved:prefrontal-core", "refusal":refusal(handle_value(None, None, Some(&retired), &request()).await)},
            ]
        });
        let generated = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        if let Some(output) = std::env::var_os("PUSH_TARGETS_V2_VECTOR_OUTPUT") {
            let output = std::path::PathBuf::from(output);
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(output.join("cases.json"), generated).unwrap();
        } else {
            let cases = root.join("../../test-vectors/push-targets-v2/cases.json");
            assert_eq!(std::fs::read_to_string(cases).unwrap(), generated);
        }
    }
}
