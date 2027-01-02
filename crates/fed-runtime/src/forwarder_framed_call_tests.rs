// Framed management calls (fed-wire §8.1, §8.3, `framed-calls-v1`): the body
// is a big-endian head length, a JSON head and raw payload bytes. Covers every
// refusal before admission, the exact bytes and flag that reach the module,
// the audit rows, and the vendored framed-body-v1 corpus. Included into
// `forwarder::tests`, so the parent's helpers are in scope through `super`.

use super::*;

macro_rules! vector {
    ($name:literal) => {
        include_bytes!(concat!("../../../test-vectors/framed-body-v1/", $name)).as_slice()
    };
}

/// The corpus's body files by name, for the cases listed in `cases.json`.
fn vector_file(name: &str) -> &'static [u8] {
    match name {
        "small.bin" => vector!("small.bin"),
        "empty-payload.bin" => vector!("empty-payload.bin"),
        "max-head.bin" => vector!("max-head.bin"),
        "opaque-payload.bin" => vector!("opaque-payload.bin"),
        "short-body.bin" => vector!("short-body.bin"),
        "empty-head.bin" => vector!("empty-head.bin"),
        "oversized-head.bin" => vector!("oversized-head.bin"),
        "truncated-head.bin" => vector!("truncated-head.bin"),
        "non-json.bin" => vector!("non-json.bin"),
        "array-head.bin" => vector!("array-head.bin"),
        other => panic!("cases.json names {other}, which this test does not load"),
    }
}

fn vector_cases() -> serde_json::Value {
    serde_json::from_slice(vector!("cases.json")).unwrap()
}

/// A payload nothing else in a test contains, so finding it anywhere in the
/// store proves it was written there.
const MARKER: &[u8] = b"framed-payload-marker-\x00\xff-never-stored";

/// A framed body built by hand from the wire layout, independently of the
/// codec the forwarder uses.
fn framed_body(head: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut body = (head.len() as u32).to_be_bytes().to_vec();
    body.extend_from_slice(head);
    body.extend_from_slice(payload);
    body
}

/// The `upload` module of the corpus: `chunk` takes payloads up to `limit`
/// bytes and `plain` declares none.
fn upload_catalog(kind: WireOpKind, limit: u64) -> LocalCatalog {
    LocalCatalog {
        outbound_projection_revision: None,
        phone_declarations: Default::default(),
        operation_metadata: Default::default(),
        drain_offers: None,
            sharing: Default::default(),
        generation: 1,
        modules: vec![LocalModule {
            provides: Vec::new(),
            module_id: "upload".to_string(),
            management_concurrency: fed_core::catalog::WireConcurrency::Serial,
            operation_payload: [("chunk".to_string(), limit)].into(),
            operation_delivery: Default::default(),
            module_version: "1.0.0".to_string(),
            concurrency: None,
            tools: Vec::new(),
            management: Some(fed_core::catalog::ManagementSurface {
                operations: vec![
                    ManagementOp {
                        payload_max_bytes: None,
                        name: "chunk".to_string(),
                        kind,
                    },
                    ManagementOp {
                        payload_max_bytes: None,
                        name: "plain".to_string(),
                        kind,
                    },
                ],
                config_schema: json!({}).into(),
            }),
        }],
    }.with_test_registrations()
}

fn upload_profile() -> Profile {
    profile_with_expose(
        r#"{ "module": "upload", "operation": "chunk" },
           { "module": "upload", "operation": "plain" }"#,
    )
}

/// A framed call to the upload module; `mutating` follows the session's
/// effects-v1 rule like any other call.
fn framed_call(peer: &Peer, seq: u64, mutating: Option<bool>, body: Vec<u8>) -> InboundCall {
    let mut call = management_call_with_boot_snapshot(peer, seq, "upload", "chunk");
    call.mutating = mutating;
    call.framed = true;
    call.body = body;
    call
}

struct Rig {
    forwarder: Forwarder<FakeDispatch>,
    incoming: mpsc::Receiver<OutboundCallFrame>,
    dispatch: Arc<FakeDispatch>,
    store: Arc<FedStore>,
    dir: std::path::PathBuf,
}

impl Rig {
    /// A forwarder over `catalog`. A ledgered rig has effects-v1 and the real
    /// ledger, so a mutating call that got past admission leaves a row.
    fn new(tag: &str, catalog: LocalCatalog, ledgered: bool) -> Self {
        let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
            body: b"{\"ok\":true}".to_vec(),
            binary: false,
        }));
        let (store, dir) = temp_store(tag);
        let admission: Arc<dyn EffectAdmission> = if ledgered {
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                EffectRegistry::new(),
            ))
        } else {
            Arc::new(RingAdmission::new())
        };
        let (forwarder, incoming, _budget, _catalog_tx) = catalog_forwarder(
            Arc::clone(&dispatch),
            admission,
            Arc::clone(&store),
            4,
            ledgered,
            catalog,
        );
        Self {
            forwarder,
            incoming,
            dispatch,
            store,
            dir,
        }
    }

    async fn call(&mut self, peer: &Peer, call: InboundCall) -> OutboundCallFrame {
        self.forwarder.on_call(peer, call).await;
        recv_frame(&mut self.incoming, "the framed call's terminal").await
    }

    /// A refusal before admission: the named code, nothing dispatched, and
    /// no ledger row or execution reservation for the effect.
    fn assert_refused_before_admission(&self, frame: &OutboundCallFrame, code: &str, seq: u64) {
        assert_eq!(error_code(frame), code, "{}", error_message(frame));
        assert_eq!(self.dispatch.calls.load(Ordering::SeqCst), 0, "dispatched");
        assert_eq!(
            self.store.ledger_lookup("fp", &effect(seq)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            },
            "a refused call must leave no ledger row"
        );
        assert!(!self.forwarder.effect_registry.contains(&effect(seq)));
        assert_eq!(audit_decisions(&self.dir, &effect(seq)), vec![code.to_string()]);
    }

    /// Every byte the store has written, to search for a payload in it.
    fn store_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for name in ["store.db", "store.db-wal"] {
            if let Ok(file) = std::fs::read(self.dir.join(name)) {
                bytes.extend(file);
            }
        }
        assert!(!bytes.is_empty(), "the store wrote nothing");
        bytes
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[tokio::test]
async fn fed_call_vector_is_admitted_and_forwarded_byte_exact_with_the_framed_flag() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    // The corpus call has no `mutating` member, as on a session without
    // effects-v1, so `chunk` is a query here; a mutate would need a ledger.
    let mut rig = Rig::new("framed-vector", upload_catalog(WireOpKind::Query, 1_048_576), false);
    let mut assembler = fed_core::frame::FrameAssembler::new(16_777_216);
    let mut frames = assembler.feed(vector!("fed-call.bin")).unwrap();
    assert_eq!(frames.len(), 1);
    let frame = frames.remove(0);
    let fed_core::frame::FedHeader::Call {
        on_behalf_of: None,
        effect: wire_effect,
        module,
        surface,
        mutating,
        deadline_ms,
        framed,
        ..
    } = frame.header
    else {
        panic!("fed-call.bin carries a call");
    };
    assert!(framed);
    let call = InboundCall {
        on_behalf_of: None,
        origin: None,
        peer_call_origin_v1: false,
        effect: wire_effect,
        module,
        surface,
        mutating,
        confirmed_watermark: None,
        peer_mgmt_v1: true,
        authority_snapshot: DispatchAuthoritySnapshot {
            static_expose: peer.expose.clone().into(),
            ..test_authority_snapshot()
        },
        deadline_ms,
        framed,
        body: frame.body.clone(),
    };

    let terminal = rig.call(peer, call).await;
    assert_eq!(terminal.kind, "response", "{terminal:?}");
    let observed = rig.dispatch.observed();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].0, "upload");
    assert_eq!(observed[0].1, CallSurfaceKind::Management);
    // The corpus head is already canonical, so the executed body is the
    // received body to the byte: the same head and the payload unchanged.
    assert_eq!(observed[0].2, vector!("small.bin"));
    assert_eq!(observed[0].2, frame.body);
    assert_eq!(*rig.dispatch.framed.lock().unwrap(), vec![true]);
}

#[tokio::test]
async fn every_valid_corpus_body_decodes_and_its_payload_is_forwarded_unchanged() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let mut rig = Rig::new("framed-valid", upload_catalog(WireOpKind::Query, 1_048_576), false);
    let cases = vector_cases();
    let mut seq = 0;
    for case in cases["bodies"].as_array().unwrap() {
        let Some(head) = case.get("head") else {
            continue;
        };
        let name = case["file"].as_str().unwrap();
        let payload = hex::decode(case["payload_hex"].as_str().unwrap()).unwrap();
        let body = vector_file(name);
        seq += 1;
        let terminal = rig.call(peer, framed_call(peer, seq, None, body.to_vec())).await;
        if head.get("method").is_some() && head.get("params").is_some() {
            // A head in the management contract is admitted as sent.
            assert_eq!(terminal.kind, "response", "{name}: {terminal:?}");
            assert_eq!(rig.dispatch.observed().last().unwrap().2, body, "{name}");
        } else {
            // Framing decoded; the head then fails the management contract,
            // exactly as the same JSON would in an unframed call.
            assert_eq!(error_code(&terminal), "fed_bad_call", "{name}");
            let message = error_message(&terminal);
            assert!(!message.contains("framed body"), "{name}: {message}");
        }
        // The corpus payload, under a management head, reaches the module
        // unchanged: NUL, invalid UTF-8 and the empty payload included.
        seq += 1;
        let head = br#"{"method":"chunk","params":{}}"#;
        let terminal = rig
            .call(peer, framed_call(peer, seq, None, framed_body(head, &payload)))
            .await;
        assert_eq!(terminal.kind, "response", "{name}: {terminal:?}");
        assert_eq!(
            rig.dispatch.observed().last().unwrap().2,
            framed_body(head, &payload),
            "{name}"
        );
    }
    assert_eq!(seq, 8, "cases.json lists four valid bodies");
}

#[tokio::test]
async fn every_corpus_framing_error_is_fed_bad_call_before_admission() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let cases = vector_cases();
    let mut checked = 0;
    for case in cases["bodies"].as_array().unwrap() {
        let Some(error) = case.get("error").and_then(|e| e.as_str()) else {
            continue;
        };
        let name = case["file"].as_str().unwrap();
        // A ledgered mutating call, so a refusal that came too late would
        // show as a ledger row.
        let mut rig = Rig::new("framed-invalid", upload_catalog(WireOpKind::Mutate, 1_048_576), true);
        let terminal = rig
            .call(peer, framed_call(peer, 1, Some(true), vector_file(name).to_vec()))
            .await;
        rig.assert_refused_before_admission(&terminal, "fed_bad_call", 1);
        // The refusal names the codec's error, so each case is refused for
        // the reason the corpus states.
        let message = error_message(&terminal);
        assert!(message.contains(error), "{name}: {message} lacks {error}");
        checked += 1;
    }
    assert_eq!(checked, 6, "cases.json lists six invalid bodies");
}

#[tokio::test]
async fn a_framed_head_gets_the_strict_json_and_management_checks() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let heads: [&[u8]; 6] = [
        br#"{"method":"chunk","method":"chunk","params":{}}"#,
        br#"{"method":"chunk","params":{"n":12345678901234567890123}}"#,
        br#"{"method":"chunk","params":{"n":0.10000000000000000555}}"#,
        br#"{"method":"chunk"}"#,
        br#"{"method":"chunk","params":{},"preset":"wide"}"#,
        br#"{"method":"bad name","params":{}}"#,
    ];
    for head in heads {
        let mut rig = Rig::new("framed-strict", upload_catalog(WireOpKind::Mutate, 1_048_576), true);
        let terminal = rig
            .call(peer, framed_call(peer, 1, Some(true), framed_body(head, MARKER)))
            .await;
        rig.assert_refused_before_admission(&terminal, "fed_bad_call", 1);
    }
}

#[tokio::test]
async fn refusal_diagnostics_for_a_framed_call_without_a_payload_declaration() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let mut rig = Rig::new("framed-undeclared", upload_catalog(WireOpKind::Mutate, 1_048_576), true);
    let mut call = framed_call(
        peer,
        1,
        Some(true),
        framed_body(br#"{"method":"plain","params":{}}"#, MARKER),
    );
    call.authority_snapshot.static_expose = peer.expose.clone().into();
    let terminal = rig.call(peer, call).await;
    rig.assert_refused_before_admission(&terminal, FED_PAYLOAD_NOT_ACCEPTED, 1);
    assert_eq!(
        audit_details(&rig.dir, &effect(1)),
        vec![Some(format!(
            r#"{{"code":"{FED_PAYLOAD_NOT_ACCEPTED}","payload_bytes":{}}}"#,
            MARKER.len()
        ))]
    );
}

#[tokio::test]
async fn a_framed_call_without_a_local_catalog_is_not_accepted() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    // Before the first catalog.list answer no declaration is known, so a
    // framed call is refused rather than forwarded unchecked.
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
        body: Vec::new(),
        binary: false,
    }));
    let (store, dir) = temp_store("framed-no-catalog");
    let (forwarder, mut incoming) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
    let body = framed_body(br#"{"method":"chunk","params":{}}"#, b"x");
    forwarder
        .on_call(peer, framed_call(peer, 1, Some(false), body))
        .await;
    let terminal = recv_frame(&mut incoming, "the refusal").await;
    assert_eq!(error_code(&terminal), FED_PAYLOAD_NOT_ACCEPTED);
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
    drop(forwarder);
    drop(store);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn a_framed_call_on_the_tool_surface_is_not_accepted() {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let mut rig = Rig::new("framed-tool", tool_catalog(1, WireExecutionMode::Mutating), true);
    let mut call = effects_call(1, "stub", "stub_echo", true);
    call.framed = true;
    call.body = framed_body(br#"{"name":"stub_echo","arguments":{}}"#, MARKER);
    let terminal = rig.call(peer, call).await;
    rig.assert_refused_before_admission(&terminal, FED_PAYLOAD_NOT_ACCEPTED, 1);
}

#[tokio::test]
async fn refusal_diagnostics_for_an_oversize_payload_and_admission_at_the_limit() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let head = br#"{"method":"chunk","params":{"offset":0}}"#;
    let limit = MARKER.len() as u64;

    let mut over = Rig::new("framed-too-large", upload_catalog(WireOpKind::Mutate, limit - 1), true);
    let terminal = over
        .call(peer, framed_call(peer, 1, Some(true), framed_body(head, MARKER)))
        .await;
    over.assert_refused_before_admission(&terminal, FED_PAYLOAD_TOO_LARGE, 1);
    assert_eq!(
        audit_details(&over.dir, &effect(1)),
        vec![Some(format!(
            r#"{{"code":"{FED_PAYLOAD_TOO_LARGE}","payload_bytes":{}}}"#,
            MARKER.len()
        ))]
    );

    let mut at = Rig::new("framed-at-limit", upload_catalog(WireOpKind::Mutate, limit), true);
    let terminal = at
        .call(peer, framed_call(peer, 1, Some(true), framed_body(head, MARKER)))
        .await;
    assert_eq!(terminal.kind, "response", "{terminal:?}");
    assert_eq!(at.dispatch.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_framed_call_is_authorized_on_its_head_exactly_as_a_json_call() {
    let profile = profile_with_expose(r#"{ "module": "upload", "operation": "plain" }"#);
    let peer = &profile.peers[0];
    let body = framed_body(br#"{"method":"chunk","params":{}}"#, b"x");

    // `chunk` declares a payload but is not exposed: the exposure refusal
    // wins, so a peer cannot probe which hidden operations take payloads.
    let mut rig = Rig::new("framed-unexposed", upload_catalog(WireOpKind::Mutate, 16), true);
    let terminal = rig.call(peer, framed_call(peer, 1, Some(true), body.clone())).await;
    rig.assert_refused_before_admission(&terminal, "fed_not_exposed", 1);

    let mut rig = Rig::new("framed-unknown-module", upload_catalog(WireOpKind::Mutate, 16), true);
    let mut call = framed_call(peer, 1, Some(true), body.clone());
    call.module = "elsewhere".to_string();
    let terminal = rig.call(peer, call).await;
    rig.assert_refused_before_admission(&terminal, "fed_unknown_module", 1);

    // The mutating check reads the head's operation too: a pure declaration
    // for a mutate operation is stale.
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let mut rig = Rig::new("framed-stale", upload_catalog(WireOpKind::Mutate, 16), true);
    let terminal = rig.call(peer, framed_call(peer, 1, Some(false), body)).await;
    rig.assert_refused_before_admission(&terminal, FED_MUTABILITY_STALE, 1);
}

#[tokio::test]
async fn the_executed_body_is_the_canonical_head_plus_the_payload_unchanged() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let mut rig = Rig::new("framed-canonical", upload_catalog(WireOpKind::Mutate, 1_048_576), true);
    // Whitespace, member order and number spelling change; values do not.
    let sent_head = br#"{ "params" : { "offset" : 1E2 , "z": "\u0041" }, "method":"chunk" }"#;
    let terminal = rig
        .call(peer, framed_call(peer, 1, Some(true), framed_body(sent_head, MARKER)))
        .await;
    assert_eq!(terminal.kind, "response", "{terminal:?}");
    let canonical_head = br#"{"method":"chunk","params":{"offset":100.0,"z":"A"}}"#;
    assert_eq!(
        rig.dispatch.observed()[0].2,
        framed_body(canonical_head, MARKER),
        "the head is re-serialized with its own new length; the payload is untouched"
    );
    assert_eq!(*rig.dispatch.framed.lock().unwrap(), vec![true]);
    // The ledgered call was admitted, so it has a ledger row keyed by its
    // effect, and neither that row nor any audit row holds the payload.
    assert_ne!(
        rig.store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: true,
        }
    );
    assert!(!contains(&rig.store_bytes(), MARKER), "the payload reached the store");
}

#[tokio::test]
async fn audit_rows_record_the_method_and_payload_length_never_the_payload() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let head = br#"{"method":"chunk","params":{}}"#;

    // A pure framed success keeps its own row instead of joining the
    // per-minute read summary, so the length is recorded.
    let mut pure = Rig::new("framed-audit-pure", upload_catalog(WireOpKind::Query, 1_048_576), false);
    let terminal = pure
        .call(peer, framed_call(peer, 1, None, framed_body(head, MARKER)))
        .await;
    assert_eq!(terminal.kind, "response");
    let length = Some(format!("payload_bytes={}", MARKER.len()));
    assert_eq!(audit_decisions(&pure.dir, &effect(1)), vec!["allowed".to_string()]);
    assert_eq!(audit_details(&pure.dir, &effect(1)), vec![length.clone()]);
    assert!(!contains(&pure.store_bytes(), MARKER));

    let mut ledgered = Rig::new("framed-audit-ledgered", upload_catalog(WireOpKind::Mutate, 1_048_576), true);
    let terminal = ledgered
        .call(peer, framed_call(peer, 1, Some(true), framed_body(head, MARKER)))
        .await;
    assert_eq!(terminal.kind, "response");
    assert_eq!(
        audit_decisions(&ledgered.dir, &effect(1)),
        vec!["allowed".to_string(), "settled".to_string()]
    );
    assert_eq!(audit_details(&ledgered.dir, &effect(1)), vec![length, None]);
    assert!(!contains(&ledgered.store_bytes(), MARKER));

    // The method is the audited operation name, as for a JSON call.
    let conn = rusqlite::Connection::open(ledgered.dir.join("store.db")).unwrap();
    let tools: Vec<String> = conn
        .prepare("SELECT tool FROM fed_audit WHERE seq = 1 ORDER BY row_id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(tools, vec!["chunk".to_string(), "chunk".to_string()]);
}

#[tokio::test]
async fn an_unframed_call_to_a_payload_operation_is_an_ordinary_json_call() {
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let mut rig = Rig::new("framed-unframed", upload_catalog(WireOpKind::Mutate, 4), true);
    let mut call = framed_call(peer, 1, Some(true), Vec::new());
    call.framed = false;
    call.body = br#"{"method":"chunk","params":{"data":"a JSON value longer than the limit"}}"#
        .to_vec();
    let terminal = rig.call(peer, call).await;
    assert_eq!(terminal.kind, "response", "{terminal:?}");
    assert_eq!(
        rig.dispatch.observed()[0].2,
        br#"{"method":"chunk","params":{"data":"a JSON value longer than the limit"}}"#
    );
    assert_eq!(*rig.dispatch.framed.lock().unwrap(), vec![false]);
    assert_eq!(audit_details(&rig.dir, &effect(1)), vec![None, None]);
}

#[test]
fn the_declaration_cap_matches_subc_protocol() {
    assert_eq!(
        fed_core::catalog::MAX_DECLARED_PAYLOAD_BYTES,
        subc_protocol::framed_body::MAX_DECLARED_PAYLOAD_BYTES as u64
    );
}

/// Through the real SDK consumer: the framed body reaches the module as one
/// REQUEST with `FLAG_BINARY` set and the exact bytes the forwarder checked,
/// and a JSON call still goes out without the flag.
#[tokio::test]
async fn the_module_receives_the_framed_body_with_flag_binary_on_the_request() {
    use crate::subc::scripted_daemon::{self, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH};
    use super::route_drain::{accept_route, assert_open_pin, next_route_open};
    use subc_protocol::{Flags, Frame, FrameType, Priority};

    let (consumer, mut daemon) = scripted_daemon::start_pin_capable("framed-flag", false).await;
    let identity = subc_protocol::BindIdentity::new(
        "fed".to_string(),
        "framed-flag-test".to_string(),
    );
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(consumer, identity));
    let body = framed_body(br#"{"method":"chunk","params":{"offset":0}}"#, MARKER);
    let catalog = upload_catalog(WireOpKind::Query, 128);
    let pin = catalog.target_pin("upload").unwrap();
    let profile = upload_profile();
    let peer = &profile.peers[0];
    let (store, dir) = temp_store("pinned-framed-flag");
    let (fwd, mut rx, _, _) = catalog_forwarder(
        dispatch, Arc::new(RingAdmission::new()), store, 4, true, catalog,
    );

    for (seq, framed, body) in [
        (1, true, body),
        (2, false, br#"{"method":"chunk","params":{}}"#.to_vec()),
    ] {
        let mut inbound = framed_call(peer, seq, Some(false), body.clone());
        inbound.framed = framed;
        inbound.deadline_ms = 300_000;
        fwd.on_call(peer, inbound).await;
        if seq == 1 {
            let open = next_route_open(&mut daemon).await;
            assert_open_pin(&open, Some(&pin));
            accept_route(&daemon, &open, FIRST_ROUTE_CHANNEL, ROUTE_EPOCH);
        }
        let request = daemon.next_of(FrameType::Request).await;
        assert_eq!(request.header.channel, FIRST_ROUTE_CHANNEL, "seq {seq}");
        assert_eq!(request.header.flags.is_binary(), framed, "seq {seq}");
        assert_eq!(request.body, body, "seq {seq}");
        let response = if framed { vec![0x00, 0xff] } else { b"{}".to_vec() };
        daemon.send(Frame::build(
            FrameType::Response,
            Flags::new(framed, Priority::Interactive, true),
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            response.clone(),
        ).unwrap());
        let terminal = recv_frame(&mut rx, "the pinned call's response").await;
        assert_eq!(terminal.kind, "response", "seq {seq}");
        assert_eq!(terminal.binary, framed, "seq {seq}");
        assert_eq!(terminal.body, response, "seq {seq}");
    }
    std::fs::remove_dir_all(dir).ok();
}
