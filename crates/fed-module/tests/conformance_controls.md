<!-- Suite filenames below are relative to crates/fed-module/tests/it/. Historical line citations refer to the source-audit revision stated below. -->
# Fed-wire conformance controls (serving peer)

This inventory uses the C0–C23 names and evidence shapes from the folded campaign spec's **Named controls** section. “Confirmed” means an existing path is identified, not that a new peer/vector has passed. “Absent” means the specified mechanism or observable has not been established by the existing implementation; it must not be replaced with an invented knob. Construction and probe results are recorded individually below. Paths are relative to the repository root.

- **C0 — Noise IK initiator: confirmed.** Symbol: `fed_core::transport::initiate` (`crates/fed-core/src/transport.rs:459-502`); example: initiate on a connected `TcpStream` using a `DeviceKeypair` and the pinned responder `PublicKey`, yielding `NoiseSession` for `fed_core::session::exchange_hello`. Reader/call site: `exchange_hello` consumes `&mut NoiseSession` (`crates/fed-core/src/session.rs`). Evidence: public `initiate` builds the Noise initiator, writes msg1 and reads msg2. **Failure-surface workaround:** `initiate` returns only `TransportError`, not a byte count. `CountingStream` in `crates/fed-module/tests/it/fed_wire_conformance_budget.rs` implements `AsyncRead` over `TcpStream`, counting bytes consumed by the C0 initiator's own reads. `serving_14_12_removed_key_redial` asserts that initiation fails or times out and `bytes_read == 0` before msg2; a partial or complete msg2 would increase the counter. Its other two arms check TCP connection and the still-pinned key separately.
- **C1 — record I/O and injection primitives: confirmed.** Symbols: `NoiseSession::send_chunk`/`send_all` write plaintext as Noise outer records and `NoiseSession::recv_chunk` reads and decrypts one (`crates/fed-core/src/transport.rs:415-455`); example: `send_all(&mut stream, &frame_bytes)` and `recv_chunk(&mut stream, &mut plaintext)`. Reader/call site: `exchange_hello` uses the same transport session (`crates/fed-core/src/session.rs`); post-hello callers can use these public methods. Evidence: the writer splits at `MAX_PLAINTEXT`, and the reader appends decrypted plaintext. A public **non-validating §5 length-prefix builder exists**: `fed_core::frame::encode_frame(header_json, body)` (`frame.rs:942-951`) accepts raw header bytes. A public **splitter exists but validates**, `FrameAssembler::feed` (`frame.rs:953-1016`) parses fed frames and enforces caps/schema; there is **no public non-validating splitter pair**. For intentionally malformed input the peer can compose/split §5 prefix bytes as authored plaintext, without reimplementing JSON serialization or Noise.
- **C2 — mutating-fixture registration path: confirmed.** File/symbol: `crates/fed-module/tests/common/modeflip.rs::register_with_response_bytes`, calling `serve_with_handle(connection_file, manifest(mode), ModeFlipHandler)`; example manifest `modeflip` v1.0.0 providing tool `write`, registered against the serving daemon's connection file in `fed_wire_conformance_dedup.rs::ledgered_rig` and `fed_wire_conformance_budget.rs::ledgered_rig`. Reader/call site: the fixture's `serve_with_handle` registration; serving profiles expose `{module:"modeflip",tool:"write"}`. Evidence: `two_daemon_e2e.rs` exercises the shared registration and journal, while the serving-peer vectors register it directly on the single serving daemon. The journal/barrier construction belongs to C3, not C2.
- **C3 — hold mechanism: constructed.** Construction site: `crates/fed-module/tests/common/modeflip.rs::ModeFlipHandler::handle`, `Journal` and `register_with_response_bytes`: `gated: true` installs a zero-permit `Semaphore`, increments `entered` before awaiting it and `completed` only after `Journal::release`. Example: `serving_14_11_inflight_duplicate` records `(entered,completed)=(1,0)` while held, then releases and observes `(1,1)`. The fixture declares `Concurrency::Serial`, so a second held call may own a serving permit without entering the handler.
- **C4 — socket-drop survival: probe-confirmed.** `serving_14c_13_cross_session_budget` in `crates/fed-module/tests/it/fed_wire_conformance_budget.rs` holds two ledgered permits at serving capacity 2, proves a third call answers `fed_busy`, drops TCP without `bye`, and redials with the same key within the bounded staleness window. The 2b journal reads **entered N=1, completed 0** before and after the drop and while the redialed call answers `fed_busy` without new entry; the second held permit is queued behind the first by `Concurrency::Serial`. Release occurs only after the probe. This observes surviving permits, not an external knob.
- **C5 — ledger byte quota: confirmed.** Key: per-peer `max_ledger_bytes_per_peer`, e.g. `33_554_432` bytes (two 16 MiB reservations) in the serving profile. Reader: `RawPeer` and `Profile::parse` (`crates/fed-core/src/profile.rs:718-750,892-940`); serving quota is checked by the ledger admission path (`crates/fed-module/src/ledger.rs`). Evidence: `DEFAULT_MAX_LEDGER_BYTES_PER_PEER=268_435_456` and minimum 4096 (`profile.rs:20-42`). Feasibility must be checked in the vector: for negotiated 16 MiB cap and Q=33_554_432, three unresolved admissions reserve 50_331_648 > Q, below a row-count bound of 4096 and with sufficient execution capacity; actual negotiated cap and effective admission count must be asserted, not assumed.
- **C6 — expired floor: confirmed control and demonstrated transition.** Key: per-peer `ledger_retention_grace_ms`, example `0` in `serving_14c_6_pure_call_floor` (the parser takes the u64 without a lower-bound range check); reader `RawPeer`/`Profile::parse` (`crates/fed-core/src/profile.rs:742,916-918`); `FedStore::ledger_prune_due` uses `retention_grace_ms` (`crates/fed-module/src/store.rs:9015-9025`). Evidence: `ledger_note_confirmed_watermark` records monotonically advancing watermarks (`store.rs:8966-8980`). `serving_14c_6_pure_call_floor` sends a C21 keepalive carrying the confirmed watermark and polls an exact replay of seq 2 until it answers `fed_outcome_expired` instead of its earlier recorded terminal. Setting retention alone would not prove the transition.
- **C7 — `ledger_dispatch_max`: confirmed.** Key: per-peer `ledger_dispatch_max_ms`, e.g. `1000` with `default_deadline_ms:1000` and a call deadline >1000 ms; reader `RawPeer`/`Profile::parse` (`crates/fed-core/src/profile.rs:740-750,910-941`), consumer `Peer.ledger_dispatch_max_ms` (`crates/fed-module/src/forwarder.rs`). Evidence: parser requires value ≥ profile default deadline and ≤7_200_000 ms; `docs/fed-wire.md:497` defines dispatch bound independent of each call deadline. Hold must exceed the configured bound.
- **C8 — operation exposure: confirmed.** Key: peer `expose` entry `{ "module":"mgmt", "operation":"usage.get" }`; reader `RawExposeEntry`/`Profile::parse`, `Peer::exposes_operation` (`crates/fed-core/src/profile.rs:215-236,753-760,842-864`). Evidence: operation is a distinct axis from tool (`ExposeEntry::Operation`), validated at parse time. `serving_14b_1_surface_discrimination` respawns with a second stub instance in `management_surface` role to advertise the operation and asserts the negotiated `mgmt-v1` feature before the call.
- **C9 — changed-provides restart: absent as specified.** The existing `two_daemon_e2e.rs:515-519` calls `provider.catalog_update(mode_flip_provides(ExecutionMode::Mutating))` on a live provider; it changes *mode*, not the tool list via a stop/restart while the fed session stays up. The stub's `FAKE_AFT_TOOLS:"stub_echo,stub_hidden"` at :275 is fixed at spawn. No existing changed-provides restart control is confirmed; stopping and restarting the same stub list cannot score §14 7.
- **C10 — store predicate: confirmed.** Table/columns: `fed_audit(decision, peer_fingerprint, incarnation, seq, module, tool, outcome)` in `crates/fed-module/src/store.rs:462-475`; example predicate `SELECT COUNT(*) FROM fed_audit WHERE module='stub' AND tool='stub_hidden'`. Reader/call site: read-only `rusqlite::Connection::open_with_flags(..., SQLITE_OPEN_READ_ONLY)` after quiescence, as demonstrated in `crates/fed-module/tests/it/two_daemon_e2e.rs:388-414,584-610` for other tables. Evidence: migration creates these columns. The vector must identify the writer's actual `decision` vocabulary before adding a refusal-specific filter to this predicate.
- **C11 — sender-side catalog inflation: confirmed.** The sibling stub source `../subconscious/crates/subc-core/src/bin/fake-aft-stub.rs` reads `FAKE_AFT_TOOLS` (no stub tool-count cap); the test construction is `serving_14c_18_sender_suppression` in `crates/fed-module/tests/it/fed_wire_conformance_surface.rs`: `rig_with_tools` gives the stub `stub_echo` plus 256 `stub_extra_*` tools, then rewrites the same serving profile's `expose` list to all 257 on respawn. `build_snapshot_with_exposure` (`crates/fed-core/src/catalog.rs`) filters the provided tools against the allowlist; once all are exposed, sender Class-A's 256-tools-per-module cap is exceeded. The test waits for the local stub catalog to show all 257 before scoring the first peer snapshot. C11 is sender-only and never gates peer-sent receiver snapshots.
- **C12 — `mgmt-v1`: confirmed capability, not a measured test negotiation.** Symbol/feature: `FEATURE_MGMT_V1="mgmt-v1"`, `SUPPORTED_FEATURES` and `NegotiatedSession::peer_supports_mgmt` (`crates/fed-core/src/session.rs:49-89`); example `HelloParams.features=["mgmt-v1"]`. Reader/call site: `exchange_hello` returns negotiated session; `catalog::build_snapshot` uses the peer's management capability to include operations (`crates/fed-core/src/catalog.rs:155-166,207-236`). Evidence: supported-feature list and accessor. Vector must assert that negotiation actually includes it (C22), not pass merely because it was requested.
- **C13 — quoted rate limit: confirmed normative number, profile knob absent.** `docs/fed-wire.md:501-520` defines `effect_status` and quotes max 16 concurrent queries and sustained 32/s; example 32 queries/s. Reader/call site: serving constant `EFFECT_STATUS_RATE_PER_SECOND=32.0`, `EFFECT_STATUS_CONCURRENT_LIMIT=16` (`crates/fed-module/src/runtime.rs:178-180`). Evidence: number appears in the defining spec section and production constants. The document calls rate a profile knob, but `RawPeer` (`crates/fed-core/src/profile.rs:718-750`) contains no effect-status-rate key; no external override is claimed.
- **C14 — coalescing observable: absent.** `docs/fed-wire.md:519` promises duplicate concurrent `effect_status` queries are coalesced to one lookup/response, but no existing per-lookup store counter or external predicate is established for a coalescing-disabled mutation. A single wire reply is not evidence of one store lookup. No counter is added in this slice.
- **C15 — gate invocation: constructed.** `scripts/local-gates.sh --e2e` runs `scripts/e2e-gates.sh` (submitted through `scripts/e2e-remote.sh` from the local computer), which invokes `cargo test --locked -p fed-module --test it -- --ignored <suite>::` once per suite, alongside the other end-to-end tests. The suite list in `scripts/e2e-gates.sh` is the authoritative inventory of which conformance and end-to-end suites the gate runs; it is not repeated here, so a suite added there needs no edit to this entry.
- **C16 — hot reload: absent.** Required: live daemon re-reads `FED_PROFILE` after an external change. Existing `two_daemon_e2e.rs:265-290` passes `FED_PROFILE` only at process spawn; `Profile::parse` (`crates/fed-core/src/profile.rs:769-776`) parses the text but is not a reload trigger. No confirmed live-profile-reload call site or external knob; use a bounded respawn where the spec permits it, not a claimed hot reload.
- **C17 — ledger count quota: confirmed.** Key: per-peer `max_ledger_rows_per_peer`, e.g. `1`; reader `RawPeer` and `Profile::parse` (`crates/fed-core/src/profile.rs:744,919-925`); ledger admission uses the validated `Peer.max_ledger_rows_per_peer` (`profile.rs:189`). Evidence: minimum 1 and default 4096 (`profile.rs:20,41`), so a second outstanding effect can exercise the count bound with byte quota and execution budget kept non-binding.
- **C18 — watermark-frees-quota: confirmed mechanism, transition still needs observation.** Symbol: `FedStore::ledger_note_confirmed_watermark` (`crates/fed-module/src/store.rs:8966-8980`) stores the example `{incarnation:I,seq:1}`; retention reader `ledger_prune_due` (:9015-9025), producer `ServingLedger` (`crates/fed-module/src/ledger.rs:159-173`). Evidence: it advances the confirmed watermark and retention prunes due rows. A test still needs C6 retention, C21 `keepalive_header` and evidence that quota usage actually falls; watermark alone does not immediately free quota.
- **C19 — record carrying capacity: probe-confirmed outcome at the header.** `serving_14c_17_catalog_body_cap` (`crates/fed-module/tests/it/fed_wire_conformance_surface.rs`) advertises a 16 MiB negotiated cap, sends a `catalog` header declaring 2 MiB with one body byte via the C1 record writer, and reads a typed `fed_protocol_violation` close before sending the remainder. The 1 MiB catalog-specific cap rejects at assembly on the header; writing the full 2 MiB is not possible because the remaining write fails with `BrokenPipe`. A small catalog is sent and accepted first as the negative control. This probe demonstrates that the path transmits the declaration and observes the early close, not that it can deliver an entire 2 MiB catalog.
- **C20 — local-consumer re-export observation: confirmed existing two-daemon path, not present in the proposed one-daemon rig.** File/symbol: `crates/fed-module/tests/it/two_daemon_e2e.rs:437-443,485-504` uses `connect_consumer(&rig.origin.connection_file)`, `wait_for_module` with example `fed:<serving-fp>:stub`, and `catalog_modules` (`tests/common/mod.rs:131-141,181-186`) whose reader calls `control_rpc({"op":"catalog.list"})`. Evidence: the existing test observes a re-export from its origin daemon. A single serving daemon with only a scripted peer does not itself create an origin `fed:*` provider; channel-4 checks needing one cannot be claimed from that rig without a separate permitted consumer/provider arrangement.
- **C21 — peer frame builders: confirmed.** Symbols: `fed_core::session::{catalog_header, effect_status_header, keepalive_header, encode_hello, call_header, bye_header}` (`crates/fed-core/src/session.rs:112,1229-1301,1337-1344`); examples `catalog_header(1)`, `effect_status_header(I,1)`, `keepalive_header(Some(&effect))`. Reader/call site: `NoiseSession::send_all` (C1) sends `encode_frame` bytes, and `FrameAssembler::feed` receives valid frames (`crates/fed-core/src/frame.rs:942-1016`). Caller-supplied hello with unknown fields and unknown frame type have **no named public builder**; use the C1 raw-header path (with caller-authored plaintext, not a test-side JSON serializer). `encode_hello` covers an ordinary hello, not arbitrary unknown fields.
- **C22 — `NegotiatedSession` accessors: confirmed.** Public fields `peer_max_body_bytes`, `peer_max_in_flight`, `peer_features` and `peer_supports_effects`/`peer_supports_mgmt` (`crates/fed-core/src/session.rs:49-89`); example assert peer cap `16_777_216`, in-flight `64`, `effects-v1` present. Reader/call site: `exchange_hello` returns `NegotiatedSession`; evidence: public struct fields and feature methods. These are the *peer-advertised* values; the peer's own advertised receive limit must also be checked where the vector says negotiated cap.
- **C23 — persisted catalog generation: probe-confirmed.** `serving_14c_18_sender_suppression` (`crates/fed-module/tests/it/fed_wire_conformance_surface.rs`) reads the under-cap `stub_echo` snapshot at **G1=1**, stops and waits for the daemon, rewrites the profile on the same rig/data home and key to expose 257 tools, respawns, and reads the first EMPTY snapshot at **G2=1024**. It asserts G2 > G1, not merely that a snapshot arrived; G2 ≤ G1 would be a binary/spec discrepancy, not a missing-control escape.

## Origin-side slice-0 controls and citation audit

This report is a source audit at `9fc88d6e342e854cc2bc37e3e388475241aa30f1`, the current pre-edit tree and the revision cited by the reviewed acceptance sketch. `CONFIRMED` identifies a source control, not an executed origin vector. `STALE` means the cited location exists but the conclusion in the sketch is not supported. The shorthand `:line` below retains the sketch's preceding file; ranges and comma-separated line references are transcribed as printed there. No origin test or production change is made by this report.

### Responder and rig controls

- **CONFIRMED — `fed_core::transport::respond`** (`crates/fed-core/src/transport.rs:511`): public `async fn respond<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, local: &DeviceKeypair, pinned: &[PublicKey]) -> Result<NoiseSession, TransportError>`; `initiate` is also public at :464.
- **CONFIRMED — `fed_core::session::exchange_hello`** (`crates/fed-core/src/session.rs:417`): public, symmetric `async fn exchange_hello<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, noise: &mut NoiseSession, ours: &HelloParams) -> Result<NegotiatedSession, HelloError>`; its announcing variant decodes and validates the incoming hello with `FrameAssembler::feed` at :425-490. **CONFIRMED — `encode_hello`** (:112): `pub fn encode_hello(params: &HelloParams, announce: &HelloAnnouncement) -> Vec<u8>`; `encode_frame` (:437; `frame.rs:942-951`) and `NoiseSession::send_all` (`transport.rs:427`) transmit it.
- **CONFIRMED — `NoiseSession::recv_chunk`** (`transport.rs:447`): public async read/decrypt into `&mut Vec<u8>`. **CONFIRMED — `FrameAssembler::feed`** (`frame.rs:1013`): public validated frame assembly; **`parse_header`** (:715) is public. No private responder-side codec must be copied into the test crate.
- **CONFIRMED — `call_frame_header`** (`session.rs:1319`): public `(incarnation: &str, seq: u64, k: &str, binary: bool, last: bool, body_omitted: bool) -> Vec<u8>` builds response/error call frames by `k`. **CONFIRMED — `effect_status_result_header`** (:1362): public `(incarnation: &str, seq: u64, ledger_epoch: &str, status: EffectStatusKind, k: Option<CallFrameKind>, body_omitted: bool, ledger_complete: bool) -> Vec<u8>`. **CONFIRMED — `bye_header`** (:1245), **`keepalive_header`** (:1255) and **`catalog_header`** (:1270): public `(code: &str, message: &str)`, `(confirmed_watermark: Option<&EffectRef>)`, `(generation: u64)` respectively, all returning `Vec<u8>`. Chair ruling R1 closes the fed-core question: **no fed-core slice and no fed-core API change needed**, regardless of superseded contradictory non-goal/constraint text.
- **CONFIRMED — `tests/common/mod.rs`**: `DaemonRig { pub(crate) child: tokio::process::Child, pub(crate) rig: PathBuf, pub(crate) connection_file: PathBuf, cleanup: bool }` (:51-57); `pub(crate) async fn start_daemon_in(subc_core: &Path, rig: PathBuf, previous: Option<DaemonRig>, subc_jsonc: Value) -> DaemonRig` (:76-81); `pub(crate) fn unique_temp_dir(label: &str) -> PathBuf` (:46); `pub(crate) async fn reserve_port() -> u16` (:200); `pub(crate) async fn connect_consumer(connection_file_path: &Path) -> TcpStream` (:247); `pub(crate) async fn read_frame_timeout(stream: &mut TcpStream) -> subc_protocol::frame::Frame` (:259); `pub(crate) async fn control_rpc(stream: &mut TcpStream, corr: u64, body: Value) -> subc_protocol::frame::Frame` (:270); `pub(crate) async fn catalog_modules(stream: &mut TcpStream, corr: u64) -> Vec<Value>` (:297), using `{"op":"catalog.list"}`. Entries are `Value` objects with `module_id`, `module_version`, `roles`, and nested `roles[].tools[].execution_mode` (the `two_daemon_e2e.rs:307-327,437-450` consumer checks these; management roles have `operations`, not `tools`).
- **CONFIRMED — `two_daemon_e2e.rs`**: private `async fn route_open(stream: &mut TcpStream, module_id: &str, corr: u64) -> (u16, u32)` (:106), opening `RouteTarget::ToolProvider`; private `async fn tool_call(stream: &mut TcpStream, route: (u16, u32), corr: u64, name: &str) -> subc_protocol::frame::Frame` (:133), whose JSON request has `name` and `arguments`; `async fn wait_for_module(stream: &mut TcpStream, module_id: &str, wait: Duration)` (:72); `async fn wait_for_module_gone(...)` (:89); private `fn count_origin_send_log_rows(root: &Path, module: &str) -> usize` (:339), recursively read-only SQLite-querying `send_log`. These private helpers are not yet in common. **ABSENT — consumer route-GOODBYE symbol**: `two_daemon_e2e.rs:572-610` tests disappearance through `wait_for_module_gone`/`catalog_modules`, not a received GOODBYE frame; `tests/common/mod.rs:259-295` has a generic `read_frame_timeout`, but neither file names/asserts a consumer-visible route-GOODBYE event. The `4 keepalive-loss partition` route-GOODBYE clause must remain not-checkable until the consuming protocol symbol and an assertion are identified; catalog disappearance is not that event.
- **CONFIRMED — timeout contract**: `fed_wire_conformance_smoke.rs:20-21` defines `SETUP_TIMEOUT = Duration::from_secs(30)` and `READ_TIMEOUT = Duration::from_secs(15)`; `tests/common/mod.rs` requires explicit timeout arguments from its callers. With T = 1000 ms, 15 s > 12T = 12 s.
- **CONFIRMED — ledger construction**: `runtime.rs:15171-15202` parses request `name` for a tool, `method` for management; a known catalog tool with `execution_mode` `mutating` or `unfenceable`, or a management operation with `kind` `mutate`, is ledgered. Unknown/unparsable names default to nonmutating; `runtime.rs:14979-14995` writes `send_log_intent` only when `mutation.is_some()`. The pure `tool_call` uses `{"name":name,"arguments":{}}`; `two_daemon_e2e.rs:422-467` asserts zero origin send-log rows for a pure `modeflip` call and a row after switching its execution mode to mutating.
- **STALE — immediate closed admission**: `runtime.rs:11430-11439,14909-14913` shows activation and the returned error *if* `begin_mutation` returns `Closed`, but `begin_mutation` at :8006-8059 checks `state.session.is_none()` for that return and **parks on `self.changed.notified()` when a session exists with its gate closed**; it also awaits the lane lock. A mid-activation call can park. Use the spec's spawned-task/12T-cap branch for `8 first-connect barrier`; do not promise an immediate `fed_partition` OC or make a timer-only release barrier. This is finding S0-1 affecting that row and the sketch's admission/timing assertions.
- **CONFIRMED — OS epoch**: `store.rs:567-577` adds nullable `send_log.peer_ledger_epoch` (and `peer_incarnation`) and table `peer_epoch_poison(peer_fp, peer_ledger_epoch, poisoned_ms, reason)`; the latter is readable with a read-only SQLite connection after child exit (`two_daemon_e2e.rs:339-370` illustrates a read-only store traversal). `runtime.rs:14981-14985` writes the negotiated peer ledger epoch on intent; `session.rs:127-149` emits the wire hello field `ledger_epoch`, and `session.rs:1362-1405` emits `ledger_epoch` in `effect_status_result`. `runtime.rs:11393-11401` also sets health's `poisoned_epoch` after incomplete reconciliation. OS reading `peer_epoch_poison` is the named out-of-process observation for `7 regression tripwire`; it does not depend on a health RPC field.
- **ABSENT — multi-session listening peer**: existing `ConformancePeer` owns one `stream`, `noise`, `assembler` (`tests/common/conformance_peer.rs:28-37`) and has no session-stamped OW records. `docs/fed-wire.md:78` permits two but does not supply a rig; `8 origin-lane ordering — rekey ordering arm` is not-checkable until such a control exists.
- **ABSENT — origin management gating**: (a) no receiver-side `mgmt-v1` filter: `reexport.rs:127-141` creates `ManagementSurface` whenever the catalog contains it; `docs/fed-wire.md:164` is a sender rule. `3 feature gating — mgmt-v1 catalog arm` not-checkable. (b) no named origin refusal code: `runtime.rs:13184,13395` gates outbound snapshot/serving inbound calls, `forwarder.rs:1200` is serving-side; `3 feature gating — mgmt-v1 call arm` not-checkable. (c) no existing consumer management-call helper: `two_daemon_e2e.rs:106-157` opens `RouteTarget::ToolProvider` and sends `name`, not a management `method`; `3 feature gating — mgmt-v1 call arm` and `10 origin role fidelity — management half` not-checkable until a consumer management-call symbol is established.
- **ABSENT — reachable watermark gap and second admitted ledgered call with unsettled earlier row**: `runtime.rs:8059,8104-8109` keeps the per-peer lane for an admitted call; `:11506-11516` forbids activation with unsettled rows. A second *attempt* may wait on the lane/gate, but no out-of-process sequence shown here admits it while the prior row remains unsettled. `7 watermark semantics — gap arm` and `8 origin-lane ordering — lane serialisation arm` are not-checkable under the spec's distinct missing-control labels; the ordinary sequential advance arm remains possible.
- **CONFIRMED — catalog re-application**: `runtime.rs:13466-13479` passes every received catalog's `generation` and body into `process_catalog_with_credit`; `:9375-9432` translates it and queues a replacement reconcile, preferring the newer generation in one session. `two_daemon_e2e.rs:422-467` demonstrates live mode reclassification in a two-daemon setup. For `10 reclassification`, a higher generation changes the same `module_id` entry's `roles` from `tools[].execution_mode` (tool-only with concurrency) to `ManagementSurface` `operations` (management-only, no `tools`), and possibly `module_version` if authored differently; no need to change module identity. `reexport.rs:127-153` selects those roles. This establishes the path, not an executed scripted-peer test.
- **ABSENT — out-of-process fault drive**: `runtime.rs:14996-14999,15044-15047,15094-15099,15230-15233,15417-15420` compiles `FaultPoint` checks with `#[cfg(any(test, feature = "fault-hooks"))]`; `store.rs:13011-13017` holds an in-process `FaultHooks` registry. The rig's `build_subc_binary` (`tests/common/mod.rs:187-197`) builds sibling `ck-subc` with `cargo build --bin` and `two_daemon_e2e.rs:175-179` starts the ordinary `ck-callosum` binary, not a fault-feature build; no named external trigger for `FaultPoint::AfterIntentFsyncBeforeSend` is established. No claim that the feature is impossible to compile: the joint **build-with-feature plus external-drive** e2e control is absent. Ordering arms remain `deferred-fault-injection`.
- **CONFIRMED — origin store recreation procedure**: keep the device-key file outside `<rig>/data`; stop the child and await exit while retaining the rig tree (requires additive retain helper because `DaemonRig::drop` removes it and `start_daemon_in(Some(previous))` immediately recreates data; `tests/common/mod.rs:59-66,84-92,113-121`); delete `<rig>/data`; restore `verified: true` in profile (`store.rs:5843-5880`, `main.rs:120-160` strip/migrate it once); call `start_daemon_in(bin, rig, None, cfg)` to recreate data and re-migrate trust. `store.rs:139-160,454-457` keeps roster and incarnation in that deleted store, so a fresh store mints a changed incarnation and imports the verified peer again. This is a source-confirmed procedure, **not** an executed recreation probe in this documentation-only slice.
- **CONFIRMED — `2 epoch before busy` is closed not-checkable**, not deferred: no external origin ledger-budget knob. `ORIGIN_SEND_LOG_HARD_CAP_BYTES = 1 << 30` at `runtime.rs:5724`, installed at :5755; `configure_origin_send_log_capacity_for_test` at :7826-7843 and `test_force_mint_busy` at :7875-7878 are `#[cfg(test)]`. `15 busy settles not_sent` is independent: its input is a peer-sent `fed_busy` terminal to an already admitted call (`runtime.rs:15382-15389`), not local mint-budget exhaustion.

### Acceptance-sketch citation register

Each cell preserves the sketch's citation spelling, including shorthand `:` references; the prefix within a cell is the file named immediately before it in the sketch. `CONFIRMED` means the cited source supports the *local fact*, even when a separate inference is marked STALE below. Every cited location in sketch lines 8-34 is inventoried here.

| Sketch line / affected claim | Verbatim path:line citations from sketch | Result |
| --- | --- | --- |
| 8 dial/profile | `crates/fed-core/src/profile.rs:179`; `docs/fed-wire.md:39`; `crates/fed-core/src/profile.rs:141`; `crates/fed-module/src/runtime.rs:21-23`; `docs/fed-wire.md:40,42`; `crates/fed-core/src/profile.rs:184-192` | CONFIRMED |
| 9 keepalive knobs | `crates/fed-module/src/runtime.rs:12567`; `crates/fed-core/src/profile.rs:16-17,904-909`; `crates/fed-module/tests/common/serving_peer.rs:126`; `docs/fed-wire.md:536` | CONFIRMED |
| 10 watermark publication | `docs/fed-wire.md:128`; `crates/fed-core/src/frame.rs:148,744`; `crates/fed-core/src/session.rs:999-1001`; `:1026`; `crates/fed-module/src/runtime.rs:15469-15479` | CONFIRMED locations; STALE inference that a newly activated session has no watermark until it settles a call: `runtime.rs:11289-11297` loads a pre-existing settled watermark into the session. Finding S0-2 affects `7 watermark semantics — advance arm` and any fresh-session absence assertion. |
| 11 mutating lane | `crates/fed-module/src/runtime.rs:8059`; `:8104-8109`; `:11392,11430-11439,11506-11516` | CONFIRMED for admitted calls, not for unadmitted waiting attempts |
| 12 admission barrier | `crates/fed-module/src/runtime.rs:11359-11368`; `:11430-11439`; `:14909-14913` | STALE immediate-return inference; S0-1 (`runtime.rs:8049-8052,8057`) |
| 13 unanswered recovery | `crates/fed-module/src/recovery.rs:28,492-498`; `:462-464`; `crates/fed-module/src/runtime.rs:11479-11502`; `:11402-11407`; `docs/fed-wire.md:41,542` | CONFIRMED |
| 14 recovery settlement | `crates/fed-module/src/recovery.rs:374-437`; `:383-388`; `:408-428` | CONFIRMED |
| 15 poison | `crates/fed-module/src/store.rs:270-271,571-574`; `crates/fed-module/src/recovery.rs:200-240`; `crates/fed-module/src/runtime.rs:11398-11401` | CONFIRMED |
| 16 activation queries | `crates/fed-module/src/recovery.rs:151-231`; `crates/fed-module/src/runtime.rs:11365-11390,11472-11494` | CONFIRMED |
| 17 Noise legs | `crates/fed-core/src/transport.rs:464,511` | CONFIRMED |
| 18 send-log | `crates/fed-module/src/store.rs:485`; `:496`; `:7604-7605`; `crates/fed-module/src/runtime.rs:14981-14995`; `:14962` | CONFIRMED |
| 19 local refusal | `crates/fed-module/src/runtime.rs:14945-14949`; `:14951-14960`; `:14962`; `:14981`; `:15162-15169` | CONFIRMED |
| 20 local busy | `crates/fed-module/src/runtime.rs:14903-14907`; `:7847-7878`; `:5724,5755`; `:7868-7873`; `:7826-7843`; `:7875-7878`; `:5026`; `crates/fed-module/src/forwarder.rs:968-979,1598`; `crates/fed-module/src/ledger.rs:378` | STALE claim that Busy is **only** minted by `mint_guard_locked`: `runtime.rs:8027-8029` also returns Busy when demand capacity is full. Finding S0-3 affects `2 epoch before busy`'s explanatory premise, not its closed budget-knob disposition: no externally forced *origin ledger budget* is established. Other cited local facts CONFIRMED. |
| 21 outcomes | `crates/fed-module/src/runtime.rs:14909-14913`; `:15086-15092`; `:15218-15226`; `:14945-14949`; `:14951-14960`; `:15213,15295-15301`; `:15483-15499` | CONFIRMED conditional on `Closed` actually returned (S0-1) |
| 22 surface | `crates/fed-module/src/runtime.rs:15032`; `:14849-14855`; `docs/fed-wire.md:164`; `:198,209` | CONFIRMED |
| 23 management | `crates/fed-module/src/runtime.rs:13184`; `:13395`; `crates/fed-module/src/forwarder.rs:1200`; `crates/fed-module/src/reexport.rs:136-138`; `:143-153` | CONFIRMED absences in inspected path |
| 24 terminal settlement | `crates/fed-module/src/runtime.rs:15352-15401`; `:15421-15433`; `:15306-15350`; `:15409-15416` | CONFIRMED |
| 25 watermark | `crates/fed-module/src/store.rs:7718-7729`; `crates/fed-module/src/runtime.rs:15469-15479`; `:15019-15042` | CONFIRMED computation; reachability of a gap absent |
| 26 downgrade | `crates/fed-module/src/runtime.rs:11014-11035` | CONFIRMED |
| 27 store/roster | `crates/fed-module/src/store.rs:454-457`; `:139-160`; `crates/fed-module/tests/common/mod.rs:113-121`; `:93-96`; `crates/fed-module/src/runtime.rs:14962-14978` | CONFIRMED |
| 28 rig lifecycle | `crates/fed-module/tests/common/mod.rs:84-92,113-114`; `:59-66` | CONFIRMED |
| 29 verified migration | `crates/fed-module/src/store.rs:5843-5880`; `crates/fed-module/src/main.rs:120-160` | CONFIRMED |
| 30 serving busy | `forwarder.rs:1595-1600`; `ledger.rs:365-379`; `crates/fed-module/src/forwarder.rs:5415` | CONFIRMED (`forwarder.rs` and `ledger.rs` are under `crates/fed-module/src/`) |
| 31 reap | `docs/fed-wire.md:536`; `:535`; `:540`; `:41,542` | CONFIRMED normative text; consumer GOODBYE symbol remains absent in rig |
| 32 rekey | `docs/fed-wire.md:75,77`; `:76`; `:78`; `:542` | CONFIRMED normative text, not a multi-session rig |
| 33 phase-1 peer | `crates/fed-module/tests/common/conformance_peer.rs:28-37`; `:35-36,53,61,148-159`; `:130-136` | CONFIRMED |
| 34 fault hooks | `crates/fed-module/src/runtime.rs:14996-14999,15044-15047,15094-15099,15230-15233,15417-15420` | CONFIRMED feature guards, no external control |

The remaining acceptance-sketch citations (including those repeated in the vector descriptions) are registered below. Citations to the same path/range as an earlier row retain that earlier result; S0-1 through S0-3 override any contradictory conclusion. A bare `:line` inherits the preceding explicit path in its source paragraph.

| Sketch line / claim | Verbatim cited locations | Result |
| --- | --- | --- |
| 39 multi-session | `docs/fed-wire.md:78`; `crates/fed-module/tests/common/conformance_peer.rs:28-37` | CONFIRMED text/absent rig |
| 40 management | `crates/fed-module/src/reexport.rs:127-141`; `docs/fed-wire.md:164`; `crates/fed-module/src/forwarder.rs:1200` | CONFIRMED absent parts (a)-(c) |
| 41 admission | `crates/fed-module/src/runtime.rs:8059,8104-8109`; `:11392,11506-11516` | CONFIRMED admitted serialization; waiting attempt caveat S0-1 |
| 42 GOODBYE | `docs/fed-wire.md:540` | CONFIRMED normative text; consumer observation absent |
| 44 mutability | `crates/fed-module/src/runtime.rs:15171-15202` | CONFIRMED |
| 45 barrier | `crates/fed-module/src/runtime.rs:11430-11439,14909-14913` | STALE no-parking conclusion, S0-1 |
| 46 poison | `crates/fed-module/src/store.rs:270-271,571-574`; `crates/fed-module/src/runtime.rs:11398-11401` | CONFIRMED |
| 53 timing | `crates/fed-core/src/profile.rs:16`; `docs/fed-wire.md:536`; `crates/fed-module/src/runtime.rs:12567` | CONFIRMED |
| 55 deadline | `crates/fed-core/src/profile.rs:18-19`; `crates/fed-module/src/runtime.rs:15204-15213`; `:14909-14913` | CONFIRMED backstop; STALE unconditional immediate Closed, S0-1 |
| 57-59 redial/recovery | `docs/fed-wire.md:75`; `docs/fed-wire.md:41,542`; `crates/fed-module/src/recovery.rs:28,492-498`; `crates/fed-module/src/runtime.rs:11402-11407` | CONFIRMED |
| 62,64 evidence/kill | `crates/fed-module/tests/conformance_coverage.md:7`; `crates/fed-module/src/runtime.rs:15019-15042,15469-15479`; `:15421-15433`; `:11402-11407` | CONFIRMED source facts |
| 66 registration | `crates/fed-module/tests/conformance_coverage.md:3` | CONFIRMED one-disposition rule |
| 75 partition | `crates/fed-module/src/runtime.rs:11365-11390,11472-11494`; `crates/fed-module/src/recovery.rs:151-231` | CONFIRMED |
| 76 pure partition | `crates/fed-module/src/runtime.rs:15218-15226` | CONFIRMED |
| 77 watermark | `crates/fed-module/src/store.rs:7718-7729`; `docs/fed-wire.md:540` | CONFIRMED source facts |
| 79 simultaneous | `docs/fed-wire.md:40,42` | CONFIRMED normative text |
| 80 body cap | `crates/fed-module/src/runtime.rs:14945-14949` | CONFIRMED |
| 82 effects | `crates/fed-module/src/runtime.rs:14951-14960` | CONFIRMED |
| 83 management catalog | `docs/fed-wire.md:164`; `crates/fed-module/src/reexport.rs:136-138` | CONFIRMED sender rule, receiver gate absent |
| 85 downgrade | `crates/fed-module/src/runtime.rs:11014-11035` | CONFIRMED |
| 86 settlement | `crates/fed-module/src/runtime.rs:15390`; `:8059,8104-8109` | CONFIRMED |
| 87 watermark advance | `crates/fed-module/src/store.rs:7718-7729`; `crates/fed-module/src/runtime.rs:15019-15042,15469-15479`; `crates/fed-core/src/session.rs:999-1001,1026` | CONFIRMED, except S0-2 fresh-session inference |
| 88 watermark gap | `crates/fed-module/src/runtime.rs:8059,8104-8109`; `:11392,11506-11516` | CONFIRMED absent reachable gap |
| 89 rekey | `docs/fed-wire.md:75-77`; `:76` | CONFIRMED normative text, rig absent |
| 91 deadline | `crates/fed-module/src/runtime.rs:15295-15301`; `:15409-15416`; `:15319` | CONFIRMED |
| 92 role fidelity | `crates/fed-module/src/runtime.rs:13184`; `docs/fed-wire.md:164`; `crates/fed-module/src/reexport.rs:143-153`; `crates/fed-module/src/runtime.rs:14849-14855,15032`; `docs/fed-wire.md:164,198,209` | CONFIRMED sources, management call absent |
| 93 peer not_sent | `crates/fed-module/src/runtime.rs:15382-15389,15427-15429`; `:14945-14995` | CONFIRMED |
| 95 epoch honesty | `crates/fed-module/src/recovery.rs:383-388,408-428`; `:200-240` | CONFIRMED |
| 97 advisory | `crates/fed-module/src/runtime.rs:15306-15350,15409-15416` | CONFIRMED |
| 98 dispatch barrier | `crates/fed-module/src/runtime.rs:11365-11390,11472-11494`; `crates/fed-module/src/recovery.rs:151-231`; `:15409-15416` | CONFIRMED activation-only query and fence |
| 99 omitted body | `crates/fed-module/src/runtime.rs:15307-15312` | CONFIRMED |
| 100 poison | `crates/fed-module/src/recovery.rs:200-240`; `crates/fed-module/src/store.rs:270-271,571-574`; `crates/fed-module/src/runtime.rs:11398-11401` | CONFIRMED |
| 101 first-connect | `crates/fed-module/src/runtime.rs:11430-11439,14909-14913`; `crates/fed-module/src/recovery.rs:408-422` | STALE immediate OC, S0-1; CONFIRMED recovery disposition |
| 103 replacement | `crates/fed-module/tests/common/conformance_peer.rs:130-136`; `crates/fed-module/src/reexport.rs:127-141,143-153` | CONFIRMED |
| 104 busy terminal | `crates/fed-module/src/runtime.rs:15382-15389`; `crates/fed-module/src/forwarder.rs:5415` | CONFIRMED distinct components |

### Full deferred-origin coverage inventory for later disposition

The complete `crates/fed-module/tests/conformance_coverage.md` table has exactly the following `deferred-origin` rows; this report does not change their current dispositions. The §14c `10 reclassification` row is currently `not-checkable` and is an additional named origin candidate, not an omitted deferred-origin row.

| Coverage location | Row label | Existing evidence text / missing control |
| --- | --- | --- |
| §14:19 | `3 origin re-export` | Requires origin local-consumer re-export. |
| §14:20 | `4 keepalive-loss partition` | Origin reaper and local consumer outcome; split into ledgered, pure and watermark arms; GOODBYE symbol absent. |
| §14:21 | `5 deterministic/simultaneous dial` | Callosum must originate the dial; split deterministic and simultaneous (no origin listener). |
| §14:22 | `6 local without transmission` | Origin cap enforcement. |
| §14:29 | `9 effect-id discipline` | Origin sequence reservation and restart; store recreation requires retained rig and re-verification. |
| §14b:51 | `3 feature gating` | Origin sends feature-gated vocabulary; mgmt catalog/call halves lack controls (a)-(c). |
| §14b:54 | `6 origin settlement` | Origin's ambiguous-row disposition; no serving journal stimulus/baseline. |
| §14b:59 | `7 watermark semantics` | Destination-scoped origin settlement/pruning; no serving journal stimulus/baseline; gap arm lacks reachable state. |
| §14b:60 | `8 origin-lane ordering` | Origin mutating lane across rekey; no serving journal stimulus/baseline; rekey peer absent, second concurrent admission unestablished. |
| §14b:62 | `9 ledgered deadline honesty` | Origin waiter and reconciliation; no serving journal stimulus/baseline. |
| §14b:63 | `10 origin role fidelity` | Origin re-export of management/mixed module; consumer management-call symbol absent. |
| §14b:65 | `11 origin not_sent` | Origin send-log settlement; no serving journal stimulus/baseline; durability ordering requires a fault cut. |
| §14c:77 | `1 epoch honesty` | Origin classification after serving-store recreation; no serving journal stimulus/baseline. |
| §14c:78 | `2 epoch before busy` | Origin classification of mismatched epoch; no serving journal stimulus/baseline. Closed not-checkable without external origin ledger-budget knob. |
| §14c:79 | `3 non-settling advisories` | Origin watermark and mutating gate; no serving journal stimulus/baseline; on-session query absent. |
| §14c:81 | `5 omitted-body replay` | Origin incomplete-row reconciliation; no serving journal stimulus/baseline. |
| §14c:83 | `7 regression tripwire` | Origin poison and health on rollback; no serving journal stimulus/baseline; OS poison is readable. |
| §14c:84 | `8 first-connect barrier` | Origin restart reconciliation; no serving journal stimulus/baseline; S0-1 requires spawned task and 12T cap, no asserted immediate OC. |
| §14c:85 | `9 recovery owns settlement` | Origin outbound waiter; no serving journal stimulus/baseline; no external writer-identity observation. |
| §14c:93 | `15 busy settles not_sent` | Origin send-log settlement; no serving journal stimulus/baseline; peer-sent `fed_busy` is knob-independent. |
| §14c:86 (additional, not deferred-origin) | `10 reclassification` | Table currently says absent scripted-peer origin re-export observable; source path for higher-generation replacement is confirmed above, but no scripted-peer test exists yet. |

No additional `deferred-origin` row occurs in the full table through §14c:111. Rows that remain unimplemented are for later slices to label individually; neither this report nor a source audit claims `covered-here`.

## Rotation controls and limits

- **C24 — successor hello barrier: constructed.** `ListeningPeer::hold_successor_hello` installs a zero-permit semaphore for subsequent sessions. TCP accepts and the predecessor's RecordReader continue independently. `WireEvent::Accepted` plus predecessor EOF establish the rotation gap; releasing a permit permits the successor hello. `origin_rotation_tcp_catalog_retained_without_demand` checks the re-export without queued calls or a successor catalog. This is a test-peer barrier, not control over the daemon's rotation trigger, drain state or clock.
- **Serving receive-bye and ledger journal: constructed from C0/C2/C3/C21/C22.** `serving_rotation_dispatch_permit_and_status_survive_successor` holds one ledgered dispatch at capacity one, sends `fed_rekey` as the peer dialer, waits for EOF, and dials the successor with the same key/incarnation. A pure call to the independent stub must receive `fed_busy` while the old permit is held; the old effect's recorded status is then read on the successor after releasing the fixture. Using the independent stub makes a reset-budget mutant answer the probe rather than silently queue behind the serial held fixture.
- **Pending recovery status barrier: constructed.** `origin_rotation_pending_status_recovers_on_successor` combines `ServeAction::Silence`, session-stamped `Received(EffectStatus)` and `rekey`: it rotates a session with a known outstanding recovery query, then answers the same effect's newly issued query on its successor. A query response is session-scoped; the vector proves recovery of the effect, not transfer of an old-session waiter.
- **Daemon rotation trigger/drain-entry: absent.** A peer bye does not induce the daemon's own send-threshold drain. The integration test cannot pause the daemon's Tokio clock or change its send threshold; activation and transmit hooks are available only in runtime unit tests. This also prevents true mutual rotation and observation of responder actions following its own rotation bye.
- **Driver close-stage / established-contender admission barrier: absent.** `ConnectionManager::admit_prepared` immediately arbitrates a contender against the active session; a test-owned socket cannot keep the daemon's loser established. The unit owner-task barrier runs after the driver's Closed event, not between receipt of a rotation bye and driver termination. Testing bye exclusion while still closing, or a third established connection while two survive, requires these daemon-side barriers, not merely a second test listener.
- **Authenticated RelayWs carrier: absent.** No spawned-daemon rig provisions relay tickets and a pairing endpoint that carries its real Noise session. TCP `ListeningPeer` cannot establish RelayWs retention or relay-only responder opening restrictions.
- **Parked-call terminal specification: absent, not a harness limitation.** Peer deadlines/grace are profile settings and C24 can hold a successor. However, fed-wire does not prescribe the local terminal when a parked call exhausts its permit gate, per-send wait budget, mutating admission deadline or reconnect grace. The coverage inventory records implementation symbols rather than asserting unspecified error mappings; a spec amendment should pin these verdicts and clock anchors.

## Real-daemon wait audit (rule 5)

Audit baseline: `49fb25150ffb21ef6c085ad4ebe405e8aa22fe56`. Line numbers below
refer to that revision, not the reformatted result. `T = 1 s`. Suite filenames
are under `crates/fed-module/tests/it/`; helper filenames are under
`crates/fed-module/tests/common/`. Bounds are safety nets unless explicitly
identified as protocol inputs. There are **7 measured-time assertions** and
**44 sub-10-second event bounds**, counted once per awaited event (a polling
loop's timeout and final deadline assertion share a bound).

### Measured-time assertions

| File:line | Assertion / observable | Baseline bound | Disposition |
| --- | --- | --- | --- |
| `fed_wire_conformance_origin_14.rs:551` | Last peer write recent relative to unanswered pure call | `last_outbound >= call_at - 2T` | Require a keepalive after the call and before partition instead |
| `fed_wire_conformance_origin_14.rs:570` | Pure session staleness | EOF at least `3T` after last write | Lower only: `3T - CLOCK_SKEW_SLACK` |
| `fed_wire_conformance_origin_14.rs:573` | Pure session reap upper window | EOF within `12T` of partition | Keepalive -> partition -> EOF order; named EOF hang barrier |
| `fed_wire_conformance_origin_14.rs:654` | Ledgered session staleness | EOF at least `3T` after last write | Lower only: `3T - CLOCK_SKEW_SLACK` |
| `fed_wire_conformance_origin_14.rs:655` | Ledgered session reap upper window | EOF within `12T` of partition | Partition before EOF; named EOF hang barrier |
| `fed_wire_conformance_origin_14b.rs:525` | Silent ledgered call deadline plus waiter backstop | `7T <= elapsed < 9T` | Lower only: `7T - CLOCK_SKEW_SLACK`; typed `fed_deadline`, effect suffix, transmitted deadline and unsettled store outcome remain |
| `conformance_peer.rs:496` | Settlement release before recovery timeout | Hold elapsed `< 10 s` | Check the actual recovery-abort bye, query-before-release and consumer-return-before-release, not host elapsed time |

`CLOCK_SKEW_SLACK = 250 ms` covers timer-start/timestamp skew only. No daemon
staleness-expiry or waiter-backstop-expiry event is exposed to the peer, and
pausing the test's clock cannot pause the daemon. These three lower bounds
retain checks against premature expiry without imposing an upper elapsed
window that host load can break. Partition anchors are the peer's last
completed frame write; the deadline anchor is immediately before the consumer
request, no later than the daemon's timer start.

### Short event bounds (raised; no mutation required just for raising a bound)

All of these now use the named 30 s hang budget. Peer wire barriers accept an
awaited-event description and include it in their timeout panic. A missing
required event fails the owning test rather than silently returning success.

| File:line | Awaited event | Baseline bound |
| --- | --- | --- |
| `fed_wire_conformance_smoke.rs:142` | Two concurrent peer handshakes | 5 s |
| `fed_wire_conformance_smoke.rs:149` | Two concurrent hellos | 5 s |
| `fed_wire_conformance_smoke.rs:171` | First session response sent | 5 s |
| `fed_wire_conformance_smoke.rs:188` | First session rekey bye sent | 5 s |
| `fed_wire_conformance_smoke.rs:224` | Second session response sent | 5 s |
| `fed_wire_conformance_smoke.rs:240` | Keepalives on both sessions | 3 s |
| `fed_wire_conformance_smoke.rs:256` | Partition command processed | 5 s |
| `fed_wire_conformance_smoke.rs:262` | First session EOF | 5 s |
| `fed_wire_conformance_origin_smoke.rs:105` | Generation-1 catalog sent | 2T |
| `fed_wire_conformance_origin_smoke.rs:122` | Consumer re-export convergence | 5T after catalog send |
| `fed_wire_conformance_origin_smoke.rs:156` | Origin call to re-exported module | 5T |
| `fed_wire_conformance_origin_14.rs:110` | Peer catalog sent | 2T |
| `fed_wire_conformance_origin_14.rs:112` | Consumer re-export convergence | 5T after catalog send |
| `fed_wire_conformance_origin_14.rs:234` | Re-exported N call | 5T |
| `fed_wire_conformance_origin_14.rs:271` | Deterministic-session anchor call | 5T |
| `fed_wire_conformance_origin_14.rs:350` | Legal call after oversized local refusal | 5T |
| `fed_wire_conformance_origin_14.rs:424` | Settled call on peer wire | 5T |
| `fed_wire_conformance_origin_14.rs:438` | Settled watermark keepalive | 2T |
| `fed_wire_conformance_origin_14.rs:530` | Unanswered pure call on peer wire | 5T |
| `fed_wire_conformance_origin_14.rs:536` | Pure partition command processed | T |
| `fed_wire_conformance_origin_14.rs:616` | Unanswered ledgered call on peer wire | 5T |
| `fed_wire_conformance_origin_14.rs:622` | Ledgered partition command processed | T |
| `fed_wire_conformance_origin_14.rs:711` | Second call before watermark partition | 5T |
| `fed_wire_conformance_origin_14.rs:719` | Watermark partition command processed | T |
| `fed_wire_conformance_origin_14b.rs:125` | Consumer module presence/absence convergence | 5T |
| `fed_wire_conformance_origin_14b.rs:184` | Next origin call(s) on peer wire | 5T |
| `fed_wire_conformance_origin_14b.rs:387` | Management role reclassification in consumer catalog | 5T |
| `fed_wire_conformance_origin_14b.rs:588` | Retiring EOF after rekey bye | 5T |
| `fed_wire_conformance_origin_14b.rs:691` | Third call on established successor | 5T |
| `fed_wire_conformance_origin_14b.rs:747` | Inflight predecessor EOF | 5T |
| `fed_wire_conformance_origin_14b.rs:807` | Successor recovery query and second call | 5T |
| `fed_wire_conformance_origin_14b.rs:858` | Pure retiring session EOF | 5T |
| `fed_wire_conformance_origin_14b.rs:883` | Pure gap predecessor EOF | 5T |
| `fed_wire_conformance_origin_14b.rs:932` | Pure gap call on successor | 5T |
| `fed_wire_conformance_origin_14c.rs:129` | Consumer re-export convergence | 5T |
| `fed_wire_conformance_origin_14c.rs:222` | Origin call on peer session | 5T |
| `fed_wire_conformance_origin_14c.rs:267` | Settled watermark keepalive | 2T |
| `fed_wire_conformance_origin_14c.rs:285` | Recovery query and status result | 5T |
| `fed_wire_conformance_origin_14c.rs:295` | Origin keepalive on successor | 2T |
| `fed_wire_conformance_origin_14c.rs:359` | Optional recovery query after advisory | 2T, ignored timeout |
| `fed_wire_conformance_origin_14c.rs:394` | Recorded sentinel recovery query | 5T |
| `fed_wire_conformance_origin_14c.rs:437` | Second origin call after busy settlement | 5T |
| `fed_wire_conformance_budget.rs:289` | Redial admitted after socket drop | Two 3T staleness windows (6 s) |
| `fed_wire_conformance_budget.rs:310` | Redial Noise/hello attempt | One keepalive interval (1 s), abort and retry |

The optional advisory query wait is now a required progress barrier: a subsequent
origin keepalive or a recovery query for the effect. Recovery can remain on the
same session or fence it and redial; the test does not require one implementation
choice. The row must remain unsettled in either case.

### Other bounds and intentional exclusions

- `fed_wire_conformance_origin_14b.rs:237`: the base's 10T settled-anchor
  keepalive bound is also raised to the shared 30 s budget.
- The 12T origin rotation/partition waits are raised to 30 s too:
  `origin_14.rs:552,637,729`; `origin_14b.rs:463,605,613,676,763,777,797,902,910`;
  `origin_14c.rs:242,247`. They are event safety nets, not protocol parameters.
- Local and shared `READ_TIMEOUT` constants (previously 15 s) now alias the 30 s
  budget. Existing 30 s setup deadlines stay unchanged.
- `origin_14b.rs:1385`: grace plus 10 s scheduling allowance becomes grace plus
  a 30 s hang budget. The configured 6 s reconnect grace and 60 s call deadlines
  remain unchanged, and the test still requires partition outcomes with no
  parked writes, not a deadline outcome.
- `conformance.rs:25` (2 s partial-body control), `surface.rs:756` (5 s negative
  snapshot-observation window), and `origin_14b.rs:864` (2T duplicate-terminal
  observation window) are **not** deadlines for required events. Their expiry
  is intentional stimulus/negative observation, not a hang failure.
- `conformance.rs:368`, `budget.rs:217,726`, and the analogous effects polling
  helpers use short read slices inside a 30 s outer barrier. A slice's silence
  is not a failure. Keepalive intervals, call deadlines, dispatch limits, grace
  inputs and scripted response delays are protocol/test inputs and are unchanged.
- `ConformancePeer` TCP, Noise and HELLO operations now have named 30 s hang
  limits instead of unbounded awaits. The listening supervisor owns session
  tasks, and each session now owns delayed replies in a `JoinSet`; peer teardown
  aborts both. The existing daemon rig's Drop kills the spawned daemon on panic.
- No catalogue row expects a diagnostic altered by this sweep. In particular,
  `exactly-once-origin-ambiguous-settlement-rig` still expects `left: "not_sent"`.
  No `mutations.toml` change or catalogue rerun is needed for a renamed diagnostic.

### Verification and deliberate breaks

Toolchain: `rustc 1.99.0 (b940084d7 2026-09-28)`,
`cargo 1.99.0 (5f94df478 2026-08-27)`. Package checks:
`cargo check --locked -p fed-module --tests` and
`cargo clippy --locked -p fed-module --tests -- -D warnings` passed.
`cargo --locked fmt --all --check` is the formatting gate (`cargo fmt --locked`
is not supported by cargo-fmt). No production source or test registration was
changed; the `it` registry still contains 194 tests.

Each module filter below was run sequentially with the same ignored-test command
used by `scripts/local-gates.sh --e2e`, adding `--test-threads=1`:
`cargo test --locked -p fed-module --test it -- --ignored <module>:: --test-threads=1`.
This executes the conformance portion of that gate, not the unrelated workspace
or WAN gates.

| Module | Passed / failed |
| --- | --- |
| `fed_wire_conformance_smoke` | 1 / 0 |
| `fed_wire_conformance_refusals` | 5 / 0 |
| `fed_wire_conformance_surface` | 5 / 0 |
| `fed_wire_conformance_dedup` | 3 / 0 |
| `fed_wire_conformance_budget` | 6 / 0 |
| `fed_wire_conformance_effects_v2` | 5 / 0 |
| `fed_wire_conformance_origin_smoke` | 1 / 0 |
| `fed_wire_conformance_origin_14` | 7 / 0 |
| `fed_wire_conformance_origin_14b` | 20 / 0 |
| `fed_wire_conformance_origin_14c` | 5 / 0 |
| **Conformance total** | **58 / 0** |
| `serving_drain_e2e` (shared read helper regression) | 1 / 0 |

The existing nonignored
`fed_wire_conformance_smoke::listening_peer_reuses_listener_and_key_for_concurrent_sessions`
also passed. It now drives a held call, an effect-status query and consumer-return
barrier through `release_settlement`, checking no early reply and query-before-reply
order; no new test function was added.

All four origin modules passed three additional rounds, **33 / 0 each round,
99 / 0 total**, with unchanged counts. No artificial load was applied: the tool on
the shared computer refuses synthetic CPU load. The chair approved using the existing shared
load instead. `uptime` before/after each round reported 1/5/15-minute averages:

| Round | Before | After |
| --- | --- | --- |
| 1 | 50.22 / 51.86 / 64.62 | 57.93 / 58.65 / 64.76 |
| 2 | 57.93 / 58.65 / 64.76 | 62.98 / 61.81 / 64.37 |
| 3 | 62.98 / 61.81 / 64.37 | 93.10 / 88.25 / 76.00 |

Comments were reviewed by the chair, who requested that lower-bound slack cover
only start-point skew: the resulting named slack is 250 ms, not a keepalive
interval. The chair also authorized the one-argument test-only change in
`common/binary_cache.rs`: the nested sibling build now uses `--locked` so the rig
cannot rewrite another checkout's lockfile. Its existing captured-output failure
prints cargo's full stderr, including any lockfile refusal.

For every break below, the live implementation was staged first and the working
`git diff --stat` was empty. Each mutant included the `NON-VACUITY BREAK` marker,
produced a nonempty diff, was tested to termination, then was restored with
`git checkout -- <path> && touch <path>`; the working diff was empty again.
No mutant is part of the committed implementation. Near-threshold controls clamp
only the test's observed value; the ordinary tests read actual wire timestamps
or `started.elapsed()`. These controls exercise the predicates without depending
on a loaded host to schedule a deliberately premature peer timer on time.

| Break | Only red test (module prefix abbreviated below) | Diagnostic | Other tests |
| --- | --- | --- | --- |
| Reverse call-before-keepalive expectation | `origin_14::origin_4_2_keepalive_loss_pure` | `OW: live keepalive must follow the unanswered call` | Other six `origin_14` tests passed |
| Reverse keepalive/partition/EOF expectation | `origin_14::origin_4_2_keepalive_loss_pure` | `OW: live keepalive, partition and EOF must occur in that order` | Other six `origin_14` tests passed |
| Reverse ledgered partition-before-EOF expectation | `origin_14::origin_4_1_keepalive_loss_ledgered` | `OW: partition must precede ledgered EOF` | Other six `origin_14` tests passed |
| Clamp pure EOF observation to 2749 ms after the last write | `origin_14::origin_4_2_keepalive_loss_pure` | `OW: reaped before minimum peer silence` | Other six `origin_14` tests passed |
| Clamp ledgered EOF observation to 2749 ms after the last write | `origin_14::origin_4_1_keepalive_loss_ledgered` | `OW: premature partition` | Other six `origin_14` tests passed |
| Clamp deadline elapsed observation to 6749 ms | `origin_14b::origin_14b_9_ledgered_deadline` | `deadline terminal preceded the minimum backstop: 6.749s` | Other nineteen `origin_14b` tests passed |
| Invert the actual recovery-abort-before-release guard | `smoke::listening_peer_reuses_listener_and_key_for_concurrent_sessions` | `origin abandoned the held effect_status query` | `serving_smoke_handshake_and_exposed_call` passed |
| Expect a reply before held settlement is released | `smoke::listening_peer_reuses_listener_and_key_for_concurrent_sessions` | `settlement must not be sent before consumer return and release` | `serving_smoke_handshake_and_exposed_call` passed |
| Reverse query-before-settlement-reply expectation | `smoke::listening_peer_reuses_listener_and_key_for_concurrent_sessions` | `effect-status query must precede settlement reply` | `serving_smoke_handshake_and_exposed_call` passed |

In that table `origin_14`, `origin_14b`, and `smoke` stand for
`fed_wire_conformance_origin_14`, `fed_wire_conformance_origin_14b`, and
`fed_wire_conformance_smoke`. The green complements were the following named
tests, excluding each row's red test:

- `origin_14`: `origin_3_1_reexport`, `origin_4_1_keepalive_loss_ledgered`,
  `origin_4_2_keepalive_loss_pure`, `origin_4_3_keepalive_loss_watermark`,
  `origin_5_1_deterministic`, `origin_6_1_local_without_transmission`,
  `origin_9_1_effect_id_discipline`.
- `origin_14b`: `origin_14b_10_reclassification`, `origin_14b_10_tool_role_fidelity`,
  `origin_14b_11_peer_terminal_not_sent`, `origin_14b_3_effects_gating`,
  `origin_14b_3_feature_downgrade`, `origin_14b_6_ambiguous_settlement`,
  `origin_14b_7_watermark_advance`, `origin_parked_capacity_full`,
  `origin_parked_grace_expiry`, `origin_parked_grace_not_renewed`,
  `origin_parked_mutating_wait_budget`, `origin_parked_pure_wait_budget`,
  `origin_rotation_gap_pure_call_uses_successor`,
  `origin_rotation_inflight_predecessor_reconciles_before_successor_call`,
  `origin_rotation_open_pure_call_discloses_effect_once`,
  `origin_rotation_pending_status_recovers_on_successor`,
  `origin_rotation_rekey_ordering_and_retained_route`,
  `origin_rotation_tcp_catalog_retained_without_demand`,
  `serving_rotation_dispatch_permit_and_status_survive_successor`.

Bound-only changes are listed above and need no deliberate break. No mutation
catalogue diagnostic changed, so no `ckdev-mutate run --only <id>` was required
(the installed runner was confirmed as `ckdev-mutate 0.8.0`).
