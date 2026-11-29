//! Durable, quiet result delivery. Core, not callosum, decides whether a stored
//! source scope is live or has an owning head that can receive a worker's result.

use super::{deferred_activation::Source, RendezvousRuntime};
use crate::{
    blocking::run_blocking,
    store::{DeferredDelivery, FedStore, DEFERRED_DELIVERY_TTL_MS},
    subc::LocalManagementCall,
};
use base64::Engine;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use subc_protocol::scope::ScopeKind;
use tokio_util::sync::CancellationToken;

const MAX_NOTICE_BYTES: usize = 16_384;
const POST_DEADLINE: Duration = Duration::from_secs(2);

pub(super) fn post_body(row: &DeferredDelivery) -> Result<Option<Vec<u8>>, serde_json::Error> {
    let source: Source = serde_json::from_str(&row.admission_context)?;
    if !matches!(source.expected.kind, ScopeKind::Head | ScopeKind::Worker)
        || !matches!(&source.scope.owner, subc_protocol::Principal::Reserved { module_id } if module_id == "prefrontal")
        || source.expected.flow_id.is_some()
        || source.expected.run_id.is_some()
    {
        return Ok(None);
    }
    let status = &row.status;
    let mut call = json!({
        "request_id": status.request_id,
        "client_request_id": status.client_request_id,
        "machine_fingerprint": row.machine_fingerprint,
        "machine_name": row.machine_name,
        "module": row.module,
        "name": row.name,
        "outcome_kind": status.outcome_kind,
        "outcome_code": status.outcome_code,
    });
    if let Some(body) = &status.result_body {
        let parsed = (!status.result_binary)
            .then(|| fed_core::strict_json::parse(body).ok())
            .flatten();
        if let Some(parsed) = parsed {
            call["result"] = parsed;
        } else {
            call["result_base64"] = json!(base64::engine::general_purpose::STANDARD.encode(body));
        }
    }
    let summary = format!(
        "“{}”: {}.{} finished with {} ({}).",
        row.machine_name,
        row.module,
        row.name,
        status.outcome_kind.as_deref().unwrap_or("unknown"),
        status.outcome_code.as_deref().unwrap_or("unknown")
    );
    // Core's notice content is a closed `{"text"}` object (any other member is
    // refused as invalid_params), and the agent reads only that text. So the
    // call, result included, rides in the text as compact JSON after the
    // summary line. Compact JSON escapes every newline, so the text's last
    // newline always starts the call, even when a machine name holds one.
    let notice = |call: &Value| -> Result<Value, serde_json::Error> {
        Ok(json!({
            "idempotency_key": status.request_id,
            "attention": "ride",
            "content": {"text": format!("{summary}\n{}", serde_json::to_string(call)?)},
        }))
    };
    let mut built = notice(&call)?;
    // Measure the notice itself, including JSON escaping and base64 expansion;
    // the management envelope and destination scope are not part of its limit.
    if status.result_body.is_none() || serde_json::to_vec(&built)?.len() > MAX_NOTICE_BYTES {
        let fields = call.as_object_mut().unwrap();
        fields.remove("result");
        fields.remove("result_base64");
        fields.insert("result_size".into(), json!(status.result_size));
        built = notice(&call)?;
    }
    if serde_json::to_vec(&built)?.len() > MAX_NOTICE_BYTES {
        tracing::warn!(target: "runtime", request_id = status.request_id, "deferred notice metadata exceeds inbox limit");
        return Ok(None);
    }
    let notice = built;
    Ok(Some(serde_json::to_vec(
        &json!({"method": "inbox.post", "params": {
            "scope": {"scope_ref": source.scope.scope_ref, "epoch": source.scope.epoch},
            "notice": notice,
        }}),
    )?))
}

/// The call object a notice carries as compact JSON after its last newline.
#[cfg(test)]
pub(crate) fn notice_call(notice: &Value) -> Value {
    let text = notice["content"]["text"].as_str().expect("notice text");
    let (_, call) = text.rsplit_once('\n').expect("summary line, then the call");
    serde_json::from_str(call).expect("call JSON")
}

fn permanent(code: &str) -> bool {
    matches!(
        code,
        "scope_ended"
            | "scope_not_yours"
            | "method_not_found"
            | "unsupported"
            | "unsupported_operation"
            | "unsupported_path"
            | "not_supported"
            | "invalid_params"
            | "content_too_large"
    )
}

/// What core's answer to one `inbox.post` means for the stored notice.
#[derive(Debug, PartialEq, Eq)]
enum PostAnswer {
    /// Core took the notice; it decides where it goes.
    Accepted,
    /// Core will never take this notice (for example its scope ended), so
    /// retrying is pointless. Carries core's code.
    Refused(String),
    /// Core could not answer now; keep the notice and retry. Carries core's
    /// code when it gave one.
    Retry(Option<String>),
}

impl PostAnswer {
    fn done(&self) -> bool {
        !matches!(self, Self::Retry(_))
    }
}

fn post_answer(reply: Result<Vec<u8>, crate::subc::LocalManagementCallError>) -> PostAnswer {
    let classify = |code: Option<&str>| match code {
        Some(code) if permanent(code) => PostAnswer::Refused(code.to_owned()),
        code => PostAnswer::Retry(code.map(str::to_owned)),
    };
    match reply {
        Err(error) => classify(error.code.as_deref()),
        Ok(body) => {
            let Ok(reply) = serde_json::from_slice::<Value>(&body) else {
                return PostAnswer::Retry(Some("malformed reply".into()));
            };
            if let Some(error) = reply.get("error").filter(|error| !error.is_null()) {
                return classify(error["code"].as_str());
            }
            if reply.get("result").is_some_and(|result| !result.is_null()) {
                PostAnswer::Accepted
            } else {
                PostAnswer::Retry(Some("empty reply".into()))
            }
        }
    }
}

async fn deliver_one(
    store: Arc<FedStore>,
    client: &dyn LocalManagementCall,
    now: u64,
    shutdown: &CancellationToken,
) -> bool {
    let scan = Arc::clone(&store);
    let row = match run_blocking("deferred delivery scan", move || {
        scan.deferred_delivery_next(now)
    })
    .await
    {
        Ok(Ok(Some(row))) => row,
        Ok(Ok(None)) => return false,
        error => {
            tracing::warn!(target: "runtime", "deferred delivery scan failed: {error:?}");
            return false;
        }
    };
    if shutdown.is_cancelled() {
        return false;
    }
    let done = if now >= row.created_ms.saturating_add(DEFERRED_DELIVERY_TTL_MS) {
        true
    } else {
        match post_body(&row) {
            Ok(None) => true,
            Ok(Some(body)) => {
                let result = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return false,
                    result = tokio::time::timeout(POST_DEADLINE,
                        client.call_management_with_error("prefrontal", body, POST_DEADLINE)) => result,
                };
                let answer =
                    result.map_or(PostAnswer::Retry(Some("timed out".into())), post_answer);
                // Core's answer is the only record of where a result went, so a
                // delivered or dropped notice is logged; retries stay at debug
                // because an unavailable core repeats them, with a delay that
                // doubles up to ten minutes.
                let request_id = &row.status.request_id;
                match &answer {
                    PostAnswer::Accepted => {
                        tracing::info!(target: "runtime", request_id, "deferred result notice delivered to core")
                    }
                    PostAnswer::Refused(code) => {
                        tracing::info!(target: "runtime", request_id, code, "core refused the deferred result notice for good; dropping it")
                    }
                    PostAnswer::Retry(code) => {
                        tracing::debug!(target: "runtime", request_id, code = code.as_deref().unwrap_or("none"), "core did not take the deferred result notice; retrying")
                    }
                }
                answer.done()
            }
            Err(error) => {
                tracing::warn!(target: "runtime", request_id = row.status.request_id, "invalid deferred delivery source: {error}");
                false
            }
        }
    };
    let id = row.status.request_id;
    match run_blocking("deferred delivery settlement", move || {
        if done {
            store.deferred_delivery_ack(&id)
        } else {
            store.deferred_delivery_retry(&id, now)
        }
    })
    .await
    {
        Ok(Ok(())) => true,
        error => {
            tracing::warn!(target: "runtime", "deferred delivery settlement failed: {error:?}");
            false
        }
    }
}

async fn run(
    store: Arc<FedStore>,
    client: Arc<dyn LocalManagementCall>,
    shutdown: CancellationToken,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            _ = tick.tick() => {}
        }
        // Bound each batch and load only one result at a time: kept replies can
        // be a MiB each, and an unavailable core must not fill memory with them.
        for _ in 0..64 {
            if !deliver_one(
                Arc::clone(&store),
                client.as_ref(),
                super::unix_now_ms(),
                &shutdown,
            )
            .await
            {
                break;
            }
        }
    }
}

impl RendezvousRuntime {
    pub fn spawn_deferred_delivery(&self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(run(
            Arc::clone(&self.shared.store),
            self.shared.dispatch.clone(),
            self.shared.shutdown.clone(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subc::LocalManagementCallError;
    use std::{collections::VecDeque, path::PathBuf, sync::Mutex};
    use subc_protocol::{
        scope::{RouteAuthorizeExpected, RouteAuthorizeScope, ScopeAttributes},
        Principal,
    };

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn post_answer_names_the_code_it_drops_or_retries_on() {
        let error = |code: Option<&str>| {
            Err(LocalManagementCallError {
                code: code.map(str::to_owned),
                message: "test".into(),
            })
        };
        let body = |value: Value| Ok(serde_json::to_vec(&value).unwrap());
        assert_eq!(
            post_answer(body(json!({"result":{"accepted":true}}))),
            PostAnswer::Accepted
        );
        assert_eq!(
            post_answer(body(
                json!({"error":{"code":"scope_not_yours","message":"x"}})
            )),
            PostAnswer::Refused("scope_not_yours".into())
        );
        assert_eq!(
            post_answer(error(Some("scope_ended"))),
            PostAnswer::Refused("scope_ended".into())
        );
        assert_eq!(
            post_answer(body(
                json!({"error":{"code":"scope_unknown","message":"x"}})
            )),
            PostAnswer::Retry(Some("scope_unknown".into()))
        );
        assert_eq!(post_answer(error(None)), PostAnswer::Retry(None));
        assert!(!post_answer(body(json!({"result":null}))).done());
    }

    #[tokio::test]
    async fn deferred_delivery_notice_owner_is_part_of_destination() {
        for (owner, accepted) in [
            ("prefrontal", true),
            ("prefrontal-core", false),
            ("prefrontalx", false),
            ("prefrontal-corex", false),
            ("another-owner", false),
        ] {
            let f = Fixture::new();
            f.seed("same-ref", ScopeKind::Worker, ScopeAttributes::default());
            let mut row = f.row(NOW).unwrap();
            let mut source: Source = serde_json::from_str(&row.admission_context).unwrap();
            source.scope.owner = Principal::Reserved {
                module_id: owner.into(),
            };
            row.admission_context = serde_json::to_string(&source).unwrap();
            let core = Core::new(vec![Answer::Accept]);
            f.conn()
                .execute(
                    "UPDATE deferred_calls SET admission_context = ?1",
                    [&row.admission_context],
                )
                .unwrap();
            deliver_one(Arc::clone(&f.store), &core, NOW, &CancellationToken::new()).await;
            assert_eq!(
                core.posts.lock().unwrap().len(),
                usize::from(accepted),
                "{owner}",
            );
            f.assert_readable();
        }
    }
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    struct Fixture {
        store: Arc<FedStore>,
        root: PathBuf,
        cleanup: Cleanup,
    }
    fn open(root: &std::path::Path) -> Arc<FedStore> {
        Arc::new(
            FedStore::open(&cortexkit_store::StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: root.join("store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        )
    }
    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("deferred-delivery-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            Self {
                store: open(&root),
                cleanup: Cleanup(root.clone()),
                root,
            }
        }
        fn reopen(self) -> Self {
            let Self {
                store,
                root,
                cleanup,
            } = self;
            drop(store);
            Self {
                store: open(&root),
                root,
                cleanup,
            }
        }
        fn conn(&self) -> rusqlite::Connection {
            rusqlite::Connection::open(self.root.join("store.db")).unwrap()
        }
        fn seed(&self, scope_ref: &str, kind: ScopeKind, attributes: ScopeAttributes) {
            let source = Source {
                principal: Principal::Reserved {
                    module_id: "submitter-secret".into(),
                },
                scope: RouteAuthorizeScope::new(
                    Principal::Reserved {
                        module_id: "prefrontal".into(),
                    },
                    scope_ref,
                    7,
                ),
                expected: RouteAuthorizeExpected::new(kind, &attributes),
                claim: json!({"kind":"agent", "agent_id":"submitter-secret"}),
                origin: None,
                target: ["fed", "peer", "messages"].join(":"),
            };
            let conn = self.conn();
            conn.execute(
                "INSERT INTO deferred_calls (request_id, namespace, client_request_id,
                admission_context, target_fingerprint, pairing_id, surface, module, name,
                mutability, admitted_ms, deadline_ms, state, not_before_ms, outcome_kind,
                outcome_code, result_body, result_size, terminal_ms, machine_name, outbox_pending)
                VALUES ('request-1', 'secret', 'client-1', ?1, 'peer', 'pair', 'tool', 'messages',
                'send', 'pure', ?2, ?2, 'settled', ?2, 'response', 'ok', ?3, 18, ?2,
                'Study computer', 1)",
                rusqlite::params![
                    serde_json::to_string(&source).unwrap(),
                    i64::try_from(NOW).unwrap(),
                    br#"{"text":"private"}"#.as_slice()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO deferred_outbox (request_id, created_ms, not_before_ms)
                VALUES ('request-1', ?1, ?1)",
                [i64::try_from(NOW).unwrap()],
            )
            .unwrap();
        }
        fn row(&self, now: u64) -> Option<DeferredDelivery> {
            self.store.deferred_delivery_next(now).unwrap()
        }
        fn assert_readable(&self) {
            let row = self
                .store
                .deferred_status("request-1", None)
                .unwrap()
                .unwrap();
            assert_eq!(row.state, "settled");
            assert_eq!(
                row.result_body.as_deref(),
                Some(br#"{"text":"private"}"#.as_slice())
            );
            assert!(!self
                .conn()
                .query_row("SELECT outbox_pending FROM deferred_calls", [], |r| r
                    .get::<_, bool>(0))
                .unwrap());
        }
    }
    enum Answer {
        Accept,
        Error(Option<&'static str>),
        Envelope(&'static str),
        Malformed,
        Pending,
    }
    struct Core {
        answers: Mutex<VecDeque<Answer>>,
        posts: Mutex<Vec<Vec<u8>>>,
        accepted: Mutex<usize>,
        entered: tokio::sync::Notify,
    }
    impl Core {
        fn new(answers: impl IntoIterator<Item = Answer>) -> Self {
            Self {
                answers: Mutex::new(answers.into_iter().collect()),
                posts: Mutex::default(),
                accepted: Mutex::new(0),
                entered: tokio::sync::Notify::new(),
            }
        }
    }
    #[async_trait::async_trait]
    impl LocalManagementCall for Core {
        async fn call_management(
            &self,
            _: &str,
            _: Vec<u8>,
            _: Duration,
        ) -> Result<Vec<u8>, String> {
            panic!("delivery must preserve structured core errors")
        }
        async fn call_management_with_error(
            &self,
            module: &str,
            body: Vec<u8>,
            deadline: Duration,
        ) -> Result<Vec<u8>, LocalManagementCallError> {
            assert_eq!(module, "prefrontal");
            assert_eq!(deadline, POST_DEADLINE);
            self.posts.lock().unwrap().push(body);
            self.entered.notify_one();
            let answer = self
                .answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra post");
            match answer {
                Answer::Accept => {
                    *self.accepted.lock().unwrap() += 1;
                    Ok(br#"{"result":{"status":"posted"}}"#.to_vec())
                }
                Answer::Error(code) => Err(LocalManagementCallError {
                    code: code.map(str::to_owned),
                    message: "scope_ended is not a parsed display message".into(),
                }),
                Answer::Envelope(code) => {
                    Ok(serde_json::to_vec(&json!({"error":{"code":code}})).unwrap())
                }
                Answer::Malformed => Ok(b"not json".to_vec()),
                Answer::Pending => std::future::pending().await,
            }
        }
    }
    async fn one(f: &Fixture, core: &Core, now: u64) -> bool {
        deliver_one(f.store.clone(), core, now, &CancellationToken::new()).await
    }

    #[tokio::test]
    async fn deferred_delivery_posts_all_head_worker_sources_leaving_liveness_to_core() {
        for (scope, kind, accepted) in [
            ("live-head", ScopeKind::Head, true),
            ("live-worker", ScopeKind::Worker, true),
            ("ended-worker-with-head", ScopeKind::Worker, true),
            ("ended-head", ScopeKind::Head, false),
            ("ended-worker-without-head", ScopeKind::Worker, false),
        ] {
            let f = Fixture::new();
            f.seed(scope, kind, ScopeAttributes::default());
            let core = Core::new([if accepted {
                Answer::Accept
            } else {
                Answer::Error(Some("scope_ended"))
            }]);
            assert!(one(&f, &core, NOW).await);
            assert!(!one(&f, &core, NOW).await);
            let posts = core.posts.lock().unwrap();
            assert_eq!(posts.len(), 1);
            let post: Value = serde_json::from_slice(&posts[0]).unwrap();
            assert_eq!(post["method"], "inbox.post");
            assert_eq!(
                post["params"]["scope"],
                json!({"scope_ref":scope,"epoch":7})
            );
            let notice = &post["params"]["notice"];
            assert_eq!(notice["idempotency_key"], "request-1");
            assert_eq!(notice["attention"], "ride");
            assert!(notice.get("replace_key").is_none());
            // Core's content object is closed: `text` must be its only member.
            assert_eq!(
                notice["content"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                ["text"]
            );
            assert_eq!(
                notice["content"]["text"]
                    .as_str()
                    .unwrap()
                    .rsplit_once('\n')
                    .unwrap()
                    .0,
                "“Study computer”: messages.send finished with response (ok)."
            );
            assert_eq!(
                notice_call(notice),
                json!({
                    "request_id":"request-1", "client_request_id":"client-1",
                    "machine_fingerprint":"peer", "machine_name":"Study computer",
                    "module":"messages", "name":"send", "outcome_kind":"response",
                    "outcome_code":"ok", "result":{"text":"private"},
                })
            );
            assert!(!String::from_utf8_lossy(&posts[0]).contains("submitter-secret"));
            assert_eq!(*core.accepted.lock().unwrap(), usize::from(accepted));
            f.assert_readable();
        }
    }

    #[tokio::test]
    async fn deferred_delivery_flow_and_run_sources_drop_without_posting() {
        for kind in [ScopeKind::Head, ScopeKind::Worker] {
            for flow in [true, false] {
                let f = Fixture::new();
                let mut attributes = ScopeAttributes::default();
                if flow {
                    attributes.flow_id = Some("flow".into());
                } else {
                    attributes.run_id = Some("run".into());
                }
                f.seed("source", kind, attributes);
                let core = Core::new([]);
                assert!(one(&f, &core, NOW).await);
                assert!(f.row(NOW).is_none());
                assert!(core.posts.lock().unwrap().is_empty());
                f.assert_readable();
            }
        }
    }

    #[tokio::test]
    async fn deferred_delivery_core_answer_table() {
        for (code, drop) in [
            (None, false),
            (Some("busy"), false),
            (Some("scope_check_unavailable"), false),
            (Some("storage_error"), false),
            (Some("executor_error"), false),
            (Some("sender_pending_cap"), false),
            (Some("scope_unknown"), false),
            (Some("scope_ended"), true),
            (Some("scope_not_yours"), true),
            (Some("method_not_found"), true),
            (Some("unsupported"), true),
            (Some("unsupported_path"), true),
            (Some("invalid_params"), true),
        ] {
            for envelope in [false, true] {
                let f = Fixture::new();
                f.seed("head", ScopeKind::Head, ScopeAttributes::default());
                let answer = if envelope {
                    Answer::Envelope(code.unwrap_or("unreachable"))
                } else {
                    Answer::Error(code)
                };
                let core = Core::new([answer, Answer::Accept]);
                assert!(one(&f, &core, NOW).await);
                assert!(f.row(NOW + 29_999).is_none());
                assert_eq!(
                    f.row(NOW + 30_000).is_none(),
                    drop,
                    "{code:?}, envelope={envelope}"
                );
                if !drop {
                    assert!(one(&f, &core, NOW + 30_000).await);
                }
                f.assert_readable();
            }
        }
        let f = Fixture::new();
        f.seed("head", ScopeKind::Head, ScopeAttributes::default());
        assert!(one(&f, &Core::new([Answer::Malformed]), NOW).await);
        assert!(f.row(NOW + 30_000).is_some());
    }

    /// Core decodes `inbox.post` params with the published inbox crate, whose
    /// notice content is closed; the live posts were refused `invalid_params`
    /// while callosum added a member. Every shape the post can take must decode.
    #[test]
    fn deferred_delivery_notice_decodes_with_cores_inbox_crate() {
        let f = Fixture::new();
        f.seed("head", ScopeKind::Head, ScopeAttributes::default());
        let mut row = f.row(NOW).unwrap();
        for (body, binary, size, expected) in [
            (
                Some(br#"{"text":"private"}"#.to_vec()),
                false,
                None,
                r#""result":{"text":"private"}"#,
            ),
            (
                Some(vec![0, 255, 1]),
                true,
                None,
                r#""result_base64":"AP8B""#,
            ),
            (
                Some(vec![0; 12_288]),
                true,
                Some(12_288),
                r#""result_size":12288"#,
            ),
            (None, false, Some(1_048_577), r#""result_size":1048577"#),
        ] {
            row.status.result_body = body;
            row.status.result_binary = binary;
            row.status.result_size = size;
            let post: Value = serde_json::from_slice(&post_body(&row).unwrap().unwrap()).unwrap();
            let request: cortexkit_role_agent_inbox::post::PostRequest =
                serde_json::from_value(post["params"].clone()).expect("core decodes the post");
            cortexkit_role_agent_inbox::post::check_notice_len(&request.notice)
                .expect("notice within core's limit");
            let expected_text = format!(
                concat!(
                    "“Study computer”: messages.send finished with response (ok).\n",
                    r#"{{"client_request_id":"client-1","machine_fingerprint":"peer","machine_name":"Study computer","module":"messages","name":"send","outcome_code":"ok","outcome_kind":"response","request_id":"request-1",{}}}"#,
                ),
                expected,
            );
            assert_eq!(post["params"]["notice"]["content"]["text"], expected_text);
        }
    }

    fn notice(row: &DeferredDelivery) -> Value {
        let body = post_body(row).unwrap().unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()["params"]["notice"].clone()
    }

    #[test]
    fn deferred_delivery_notice_limit_measures_real_serialization() {
        let f = Fixture::new();
        f.seed("head", ScopeKind::Head, ScopeAttributes::default());
        let mut row = f.row(NOW).unwrap();
        row.machine_name = "computer with escapes: \"\\\n and UTF-8: 東京".repeat(10);
        row.module = "long-module".repeat(20);
        row.status.result_body = Some(br#"{"value":""}"#.to_vec());
        let empty_size = serde_json::to_vec(&notice(&row)).unwrap().len();
        let padding = 16_384 - empty_size;
        row.status.result_body =
            Some(serde_json::to_vec(&json!({"value":"x".repeat(padding)})).unwrap());
        let at_limit = notice(&row);
        assert_eq!(serde_json::to_vec(&at_limit).unwrap().len(), 16_384);
        assert_eq!(
            notice_call(&at_limit)["result"]["value"],
            "x".repeat(padding)
        );
        row.status.result_body =
            Some(serde_json::to_vec(&json!({"value":"x".repeat(padding + 1)})).unwrap());
        let result_size = row.status.result_body.as_ref().unwrap().len();
        row.status.result_size = Some(result_size as u64);
        let over = notice(&row);
        let call = &notice_call(&over);
        assert!(call.get("result").is_none());
        assert!(call.get("result_base64").is_none());
        assert_eq!(call["result_size"], result_size);
        assert!(call.get("status_tool").is_none());
        assert!(serde_json::to_vec(&over).unwrap().len() <= 16_384);
    }

    #[test]
    fn deferred_delivery_result_encoding_matches_status_and_counts_base64_expansion() {
        let f = Fixture::new();
        f.seed("head", ScopeKind::Head, ScopeAttributes::default());
        let mut row = f.row(NOW).unwrap();
        for (body, binary) in [
            (br#"{"valid":true}"#.to_vec(), true),
            (vec![0, 255, 1], false),
            (br#"{"duplicate":1,"duplicate":2}"#.to_vec(), false),
        ] {
            row.status.result_body = Some(body.clone());
            row.status.result_binary = binary;
            let n = notice(&row);
            let call = &notice_call(&n);
            assert!(call.get("result").is_none());
            assert_eq!(
                call["result_base64"],
                base64::engine::general_purpose::STANDARD.encode(body)
            );
        }
        row.status.result_body = Some(vec![0; 12_288]);
        row.status.result_binary = true;
        row.status.result_size = Some(12_288);
        let n = notice(&row);
        assert!(notice_call(&n).get("result_base64").is_none());
        assert_eq!(notice_call(&n)["result_size"], 12_288);
        row.status.result_body = None;
        row.status.result_size = Some(1_048_577);
        assert_eq!(notice_call(&notice(&row))["result_size"], 1_048_577);
    }

    #[tokio::test]
    async fn deferred_delivery_backoff_and_expiry_keep_result_readable() {
        let f = Fixture::new();
        f.seed("head", ScopeKind::Head, ScopeAttributes::default());
        let core = Core::new((0..7).map(|_| Answer::Error(Some("scope_unknown"))));
        let mut now = NOW;
        for delay in [30_000, 60_000, 120_000, 240_000, 480_000, 600_000, 600_000] {
            assert!(one(&f, &core, now).await);
            assert!(f.row(now + delay - 1).is_none());
            now += delay;
            assert!(f.row(now).is_some());
        }
        let attempts: u32 = f
            .conn()
            .query_row("SELECT attempts FROM deferred_outbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(attempts, 7);
        f.conn()
            .execute(
                "UPDATE deferred_outbox SET not_before_ms = ?1",
                [i64::try_from(NOW + 2 * DEFERRED_DELIVERY_TTL_MS).unwrap()],
            )
            .unwrap();
        assert!(f.row(NOW + DEFERRED_DELIVERY_TTL_MS - 1).is_none());
        assert!(one(&f, &core, NOW + DEFERRED_DELIVERY_TTL_MS).await);
        assert_eq!(core.posts.lock().unwrap().len(), 7);
        f.assert_readable();
    }

    #[tokio::test]
    async fn deferred_delivery_unreachable_timeout_retries_identical_bytes() {
        let f = Fixture::new();
        f.seed("head", ScopeKind::Head, ScopeAttributes::default());
        let core = Core::new([Answer::Pending, Answer::Accept]);
        assert!(
            tokio::time::timeout(Duration::from_secs(30), one(&f, &core, NOW))
                .await
                .unwrap()
        );
        assert!(f.row(NOW + 29_999).is_none());
        assert!(one(&f, &core, NOW + 30_000).await);
        let posts = core.posts.lock().unwrap();
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0], posts[1]);
        assert_eq!(*core.accepted.lock().unwrap(), 1);
        f.assert_readable();
    }

    #[tokio::test]
    async fn deferred_delivery_shutdown_cancels_inflight_post_without_retiring_entry() {
        let f = Fixture::new();
        f.seed("head", ScopeKind::Head, ScopeAttributes::default());
        f.conn()
            .execute(
                "UPDATE deferred_outbox SET created_ms = ?1, not_before_ms = ?1",
                [i64::try_from(super::super::unix_now_ms()).unwrap()],
            )
            .unwrap();
        let core = Arc::new(Core::new([Answer::Pending]));
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run(f.store.clone(), core.clone(), shutdown.clone()));
        tokio::time::timeout(Duration::from_secs(30), core.entered.notified())
            .await
            .unwrap();
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert!(f.row(NOW).is_some());
        assert_eq!(core.posts.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn deferred_delivery_identical_retries_after_roster_rename_and_restart() {
        let f = Fixture::new();
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        crate::store::rdv_cli_begin_pairing_ceremony(
            &f.root.join("store.db"),
            peer,
            i64::MAX as u64,
        )
        .unwrap();
        crate::store::rdv_cli_confirm_pairing_ceremony_for_device(
            &f.root.join("store.db"),
            peer,
            None,
            "computer",
        )
        .unwrap();
        f.seed("head", ScopeKind::Head, ScopeAttributes::default());
        f.conn()
            .execute(
                "UPDATE deferred_calls SET target_fingerprint = ?1",
                [peer.fingerprint()],
            )
            .unwrap();
        f.conn().execute("INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms, registry_name)
            VALUES (?1, 'computer', ?2, 'Study computer')", rusqlite::params![peer.to_hex(), i64::try_from(NOW).unwrap()]).unwrap();
        let core = Core::new([
            Answer::Error(Some("scope_unknown")),
            Answer::Error(Some("busy")),
            Answer::Accept,
        ]);
        assert!(one(&f, &core, NOW).await);
        f.conn()
            .execute(
                "UPDATE rdv_registry_platform SET registry_name = 'Renamed computer'",
                [],
            )
            .unwrap();
        let f = f.reopen();
        assert!(one(&f, &core, NOW + 30_000).await);
        assert!(one(&f, &core, NOW + 90_000).await);
        assert!(!one(&f, &core, NOW + 1_000_000).await);
        let posts = core.posts.lock().unwrap();
        assert_eq!(posts.len(), 3);
        assert!(posts.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(*core.accepted.lock().unwrap(), 1);
        f.assert_readable();
    }
}
