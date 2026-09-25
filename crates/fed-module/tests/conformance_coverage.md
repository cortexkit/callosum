# Fed-wire serving conformance coverage

This is the arm-level partition of `docs/fed-wire.md` §14, §14b and §14c from the reviewed campaign spec's `acceptance_sketch`. One disposition appears per row. **Status:** `covered-here` means the named function exists and asserts the cited arm in a shipped `fed_wire_conformance_*.rs` test. C0 and C1 are confirmed, so the precondition blanket does **not** fire. If either becomes unsettled, change every `covered-here` row to `not-checkable` naming that precondition and leave other classes untouched. `not-checkable` names an absent control or observable, including an arm for which no peer assertion shipped. This table records the actual tests, not an implementation plan.

The five possible dispositions are `covered-here`, `covered-elsewhere`, `deferred-origin`, `deferred-fault-injection`, and `not-checkable`. The §14c 20 permit property has an existing unit-level `covered-elsewhere` test; its separate wire arm remains not-checkable. The existing `cross_daemon_call_succeeds_and_unexposed_is_refused` in `crates/fed-module/tests/two_daemon_e2e.rs` is not substituted for a scripted-peer wire arm. The functions are present in the five conformance integration-test files. This worktree's `scripts/local-gates.sh --e2e` does not yet register those files (C15); their presence is not evidence of gate execution.

Evidence shorthand: **2a** = stub `FAKE_AFT_EVENTS_PATH` `tool_call` count; **2b** = shared `modeflip` entered journal count. Baseline **B** means a count captured immediately before the named stimulus; **B₁** means captured after the first call entered; **Bₛ** means captured after setup/settlement/holds. A zero-dispatch assertion means the named instrument remains at that recorded baseline, not that its absolute count is zero. A ledgered dispatch row always uses **2b**, not 2a. Wire results use channel 1, store after child exit channel 3, and local consumer re-export channel 4. No absent-frame claim is proved by timeout silence. Deferred rows have no executed dispatch stimulus or measured baseline; a not-checkable companion row may cite the proxy/baseline of its separately shipped wire arm without claiming its own assertion.

## §14 — phase-1 checklist

| ID / arm | Disposition | Test / controls / evidence |
| --- | --- | --- |
| 1 wire success | covered-here | `serving_smoke_handshake_and_exposed_call` (`fed_wire_conformance_smoke.rs`); 2a `tool_call` B → B+1. |
| 1 WAN path | not-checkable (absent WAN observable: direct TCP rig only) | No WAN path in the scripted-peer rig. |
| 1 audit row | not-checkable (absent shipped audit-row assertion) | C10 provides a store predicate, but `serving_smoke_handshake_and_exposed_call` asserts only wire success and channel-2a dispatch, not the audit row. |
| 2 wire refusal | covered-here | `serving_14_2_not_exposed` (`fed_wire_conformance_refusals.rs`); 2a `tool_call` remains B. **Loopback→dispatch proxy:** no new stub entry cannot detect a loopback frame dropped before target dispatch. |
| 2 audit row | not-checkable (absent shipped audit-row assertion) | C10 provides a store predicate, but `serving_14_2_not_exposed` asserts no audit row. **Loopback→dispatch proxy:** its unchanged 2a `tool_call` baseline B cannot detect a loopback frame dropped before dispatch. |
| 3 snapshot omits hidden | covered-here | `serving_14_3_snapshot_omits_hidden` (`fed_wire_conformance_refusals.rs`), wire catalog. |
| 3 origin re-export | deferred-origin | Requires origin local-consumer re-export. |
| 4 keepalive-loss partition | deferred-origin | Origin reaper and local consumer outcome. |
| 5 deterministic/simultaneous dial | deferred-origin | Callosum must originate the dial. |
| 6 local without transmission | deferred-origin | Origin cap enforcement. |
| 6 on-wire oversize | covered-here | `serving_14_6_onwire_oversize` (`fed_wire_conformance_refusals.rs`); also C22 for negotiated cap; typed-close partial-write/read oracle. |
| 7 changed-provides freshness | not-checkable (C9) | No `serving_14_7_catalog_freshness` function ships; no changed-provides restart while session stays up. |
| 8 unknown feature | covered-here | `serving_14_8_cross_version` (`fed_wire_conformance_refusals.rs`); later distinct exposed call succeeds. |
| 8 unknown hello field | covered-here | `serving_14_8_cross_version`; also C21 for caller-authored hello; later distinct exposed call succeeds. |
| 8 version mismatch | covered-here | `serving_14_8_cross_version`; also C21 for caller-authored hello; typed bye, not EOF/silence. |
| 8 unknown frame type | covered-here | `serving_14_8_cross_version`; also C21 for post-hello frame; later distinct exposed call succeeds. |
| 9 effect-id discipline | deferred-origin | Origin sequence reservation and restart. |
| 10 packet-capture plaintext | not-checkable (absent packet-capture observable) | No capture of outer records/Noise ciphertext. |
| 11 in-flight duplicate (pure, non-ledgered) | covered-here | `serving_14_11_inflight_duplicate` (`fed_wire_conformance_dedup.rs`); C2, C3, C21, C22; PURE (`mutating:false`) duplicate on an `effects-v1` session answers `fed_duplicate_effect`; 2b entered remains B₁ = 1 after the first call entered. **Loopback→dispatch proxy:** an unchanged 2b count cannot see a loopback frame that dies before fixture entry. |
| 11 settled replay | covered-here | `serving_14b_6_fence_dedup` (`fed_wire_conformance_dedup.rs`); also C2, C22; exact recorded terminal, 2b entered remains Bₛ after settlement. **Loopback→dispatch proxy:** unchanged 2b cannot see a frame dropped before fixture entry. The exact recorded terminal is returned byte-identically; `fed_duplicate_effect` is reserved for the pure in-flight duplicate arm above. |
| 12 redial (a), TCP connect | covered-here | `serving_14_12_removed_key_redial` (`fed_wire_conformance_budget.rs`); TCP connection succeeds on respawn. |
| 12 redial (b), still-pinned key | covered-here | `serving_14_12_removed_key_redial`; still-pinned key completes Noise IK and hello. |
| 12 redial (c), removed key | covered-here | `serving_14_12_removed_key_redial`; `CountingStream` wraps C0's initiator and counts bytes its reader consumed; test asserts zero response bytes and failure/timeout before msg2. |
| 12 live teardown | not-checkable (C16) | `serving_14_12_removed_key_redial` uses a respawn, not a live profile reload/teardown; no live-teardown assertion ships. |
| 12 re-export GOODBYE | not-checkable (C16) | No live-profile-reload or local-consumer GOODBYE assertion ships in `serving_14_12_removed_key_redial`. |
| 13 stopped/absent module | covered-here | `serving_14_13_sanitized_and_strict_json` (`fed_wire_conformance_refusals.rs`); `fed_target_unavailable` and path denylist asserted on wire; no 2a baseline is captured for the absent-module call. |
| 13 strict JSON, headers | covered-here | `serving_14_13_sanitized_and_strict_json`; duplicate keys, non-finite numbers, 200-deep nesting; §5.0 typed close per class and valid-input negative control; no 2a baseline asserted for malformed headers. |
| 13 strict JSON, catalog bodies | covered-here | `serving_14_13_sanitized_and_strict_json`; also C21; three §5.0 fuzz classes and valid-input negative control. |
| 13 strict JSON, call bodies | covered-here | `serving_14_13_sanitized_and_strict_json`; three §5.0 fuzz classes and valid-input negative control; 2a `tool_call` remains B for each refused call. |

## §14b — phase-2 checklist

| ID / arm | Disposition | Test / controls / evidence |
| --- | --- | --- |
| 1 surface and cross-axis name | covered-here | `serving_14b_1_surface_discrimination` (`fed_wire_conformance_surface.rs`); also C8, C12, C22 (`mgmt-v1` asserted). Tool dispatch scored on 2a `tool_call` B → B+1; refused management call leaves its recorded 2a baseline unchanged. |
| 2 r3-shaped call | covered-here | `serving_14b_2_r3_compat` (`fed_wire_conformance_surface.rs`); non-effects session; 2a `tool_call` B → B+1. |
| 2 unknown surface | covered-here | `serving_14b_2_r3_compat`; `CallSurface::Unknown` is expressible by fed-core's `call_header` (C21), not a caller-authored header; `fed_bad_call`, surviving session and valid-surface negative control; 2a `tool_call` remains B for refusal. |
| 2 missing mutating | covered-here | `serving_14b_2_r3_compat`; also C22 to assert `effects-v1` before stimulus. |
| 3 feature gating | deferred-origin | Origin sends feature-gated vocabulary. |
| 4 origin WAL ordering | deferred-fault-injection | In-process origin crash cut. |
| 5 serving WAL ordering | deferred-fault-injection | In-process serving crash cuts. Ledgered fixture 2b is not run; no baseline exists. |
| 6 origin settlement | deferred-origin | Origin's ambiguous-row disposition; no serving journal stimulus/baseline. |
| 6 recorded re-send | covered-here | `serving_14b_6_fence_dedup` (`fed_wire_conformance_dedup.rs`); also C2, C22; 2b entered remains Bₛ after terminal settlement; byte-identical terminal. |
| 6 fenced unseen seq | covered-here | `serving_14b_6_fence_dedup`; also C2, C22; record floor F, settle W, send F < S < W; 2b entered remains Bₛ after W settlement. |
| 6 new incarnation | covered-here | `serving_14b_6_fence_dedup`; also C2, C22; 2b entered baseline Bₛ after old incarnation settlement, record new-incarnation dispatch relative to Bₛ and old-incarnation retry unchanged from its own post-dispatch baseline. |
| 6 expired floor | covered-here | `serving_14c_6_pure_call_floor` (`fed_wire_conformance_budget.rs`); C6, C21, C22; ledgered seq 2 is recorded before watermark, then its exact replay answers `fed_outcome_expired`, never `fed_seq_fenced`; 2b entered remains Bₛ = 2 after floor establishment. |
| 7 watermark semantics | deferred-origin | Destination-scoped origin settlement/pruning; no serving journal stimulus/baseline. |
| 8 origin-lane ordering | deferred-origin | Origin mutating lane across rekey; no serving journal stimulus/baseline. |
| 8 serving mutating-false re-send | covered-here | `serving_14b_6_fence_dedup`; also C2, C22; 2b entered remains Bₛ after ledgered settlement; same effect id with `mutating:false` is dedup-blocked. |
| 9 ledgered deadline honesty | deferred-origin | Origin waiter and reconciliation; no serving journal stimulus/baseline. |
| 10 origin role fidelity | deferred-origin | Origin re-export of management/mixed module. |
| 10 wire role fidelity | not-checkable (absent serving-side wire observable) | No role-fidelity predicate on this peer's wire channel. |
| 11 origin not_sent | deferred-origin | Origin send-log settlement; no serving journal stimulus/baseline. |
| 11 byte quota | covered-here | `serving_14b_11_ledger_quota` (`fed_wire_conformance_budget.rs`); also C2, C3, C5, C21, C22; 2b entered remains Bₛ after held admissions for the refused call, not `fed_busy`. |
| 11 count quota | not-checkable (absent shipped count-quota assertion) | No count-quota stimulus/assertion shipped in `serving_14b_11_ledger_quota`; C17 is confirmed, but the function tests only byte quota. No 2b count-quota baseline was measured. |
| 11 watermark frees quota | not-checkable (absent shipped watermark-frees-quota assertion) | No watermark-frees-quota assertion shipped in `serving_14b_11_ledger_quota`; C18's mechanism is recorded but no quota-release baseline was measured. |
| 12 body_omitted | covered-here | `serving_14b_12_effect_status` (`fed_wire_conformance_budget.rs`); C2, C21, C22; wire assertion compares `body_omitted:true` and preserved kind across sessions. Ledgered dispatch instrument is 2b; this function does **not** capture a 2b baseline or assert no new dispatch during the status query (the session-1 result is its recorded outcome). |
| 12 busy rate | not-checkable (C13: absent external rate knob) | C13 quotes 16 concurrent / 32 per second but has no external rate knob; `serving_14b_12_effect_status` asserts only `body_omitted`, not busy. No busy-stimulus 2b baseline was measured. |
| 12 coalescing | not-checkable (C14) | C14 has no distinguishing coalescing observable; `serving_14b_12_effect_status` does not assert coalescing. No coalescing-stimulus 2b baseline was measured. |

## §14c — r6 exactly-once checklist

| ID / arm | Disposition | Test / controls / evidence |
| --- | --- | --- |
| 1 epoch honesty | deferred-origin | Origin classification after serving-store recreation; no serving journal stimulus/baseline. |
| 2 epoch before busy | deferred-origin | Origin classification of mismatched epoch; no serving journal stimulus/baseline. |
| 3 non-settling advisories | deferred-origin | Origin watermark and mutating gate; no serving journal stimulus/baseline. |
| 4 ambiguous dispatch | deferred-fault-injection | In-process dispatch-task failure; ledgered fixture not run, no baseline. |
| 5 omitted-body replay | deferred-origin | Origin incomplete-row reconciliation; no serving journal stimulus/baseline. |
| 6 pure-call floor | covered-here | `serving_14c_6_pure_call_floor` (`fed_wire_conformance_budget.rs`); also C6, C21, C22; `stub_echo` `mutating:false`, **2a** `tool_call` remains B before stimulus (not 2b). |
| 7 regression tripwire | deferred-origin | Origin poison and health on rollback; no serving journal stimulus/baseline. |
| 8 first-connect barrier | deferred-origin | Origin restart reconciliation; no serving journal stimulus/baseline. |
| 9 recovery owns settlement | deferred-origin | Origin outbound waiter; no serving journal stimulus/baseline. |
| 10 reclassification | not-checkable (absent scripted-peer origin re-export observable) | Requires an origin catalog consumer under the reclassification procedure. |
| 11 tombstone fail-closed | not-checkable (absent tombstone-append failure/startup observable) | No durable append failure or startup replay harness. |
| 12 dedup at capacity | covered-here | `serving_14c_12_dedup_at_capacity` (`fed_wire_conformance_dedup.rs`); also C2, C3, C21, C22; 2b entered remains Bₛ after holds and recorded effect while exact terminal replays. |
| 13 cross-session budget | covered-here | `serving_14c_13_cross_session_budget` (`fed_wire_conformance_budget.rs`); C2, C3, C4, C21, C22; C4 probe: **entered N=1, completed 0** before and after socket drop/redial, with two permits held; the serial fixture queues the second call before entry. Refused new admission leaves 2b at recorded Bₛ = (1, 0). |
| 14 permit at bound | covered-here | `serving_14c_14_permit_at_bound` (`fed_wire_conformance_budget.rs`); also C2, C3, C7, C21, C22; 2b entered Bₛ = (2, 1) after the bound call enters; a fresh refused modeflip leaves Bₛ unchanged and a later pure `stub_echo` succeeds on 2a while the bound call remains uncompleted. |
| 14 post-advisory ordering | covered-here | `serving_14c_14_permit_at_bound`; also C2, C3, C7, C21, C22; 2b entered/completed baseline (1, 0) at advisory, then (1, 1) after fixture release; later distinct `stub_echo` responds on 2a, with no second terminal for the advisory's effect before that call's terminal. No silence oracle, no C10 dependency. |
| 14 post-advisory persistence | covered-here | `serving_14c_14_permit_at_bound`; C2, C3, C7, C10, C21, C22; 2b (1, 0) at advisory → (1, 1) after completion; channel-3 `fed_audit` settled outcome `response` asserted after daemon exit. |
| 15 busy settles not_sent | deferred-origin | Origin send-log settlement; no serving journal stimulus/baseline. |
| 16 module at-cap accepted | covered-here | `serving_14c_16_catalog_class_a` (`fed_wire_conformance_surface.rs`); also C21. **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation; channel 4 is unavailable in the one-daemon rig; installation is not asserted. |
| 16 module N+1 refused | covered-here | `serving_14c_16_catalog_class_a`; also C21; whole-snapshot refusal. |
| 16 module drop-filter accepted | covered-here | `serving_14c_16_catalog_class_a`; also C21 and the §7.2 survivor-counting/drop-filter rule (lines describing entries removed before Class-A counts). **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation. |
| 16 tool at-cap accepted | covered-here | `serving_14c_16_catalog_class_a`; also C21. **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation; channel 4 is unavailable in the one-daemon rig; installation is not asserted. |
| 16 tool N+1 refused | covered-here | `serving_14c_16_catalog_class_a`; also C21; whole-snapshot refusal. |
| 16 tool drop-filter accepted | covered-here | `serving_14c_16_catalog_class_a`; also C21 and the §7.2 survivor-counting/drop-filter rule (lines describing entries removed before Class-A counts). **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation. |
| 16 ops at-cap accepted | covered-here | `serving_14c_16_catalog_class_a`; also C12, C21, C22 (`mgmt-v1` asserted). **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation; channel 4 is unavailable in the one-daemon rig; installation is not asserted. |
| 16 ops N+1 refused | covered-here | `serving_14c_16_catalog_class_a`; also C12, C21, C22; whole-snapshot refusal. |
| 16 ops drop-filter accepted | covered-here | `serving_14c_16_catalog_class_a`; also C12, C21, C22 and the §7.2 survivor-counting/drop-filter rule. **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation. |
| 16 prior provider state after refusal | not-checkable (C20: absent one-daemon re-export observation) | `serving_14c_16_catalog_class_a` checks refusal on wire but has no channel-4 provider-state assertion; C20's two-daemon re-export reader is unavailable in the one-daemon rig. |
| 17 declared over catalog cap | covered-here | `serving_14c_17_catalog_body_cap` (`fed_wire_conformance_surface.rs`); C21, C22; 1 MiB + 1 declaration exceeds the catalog-specific cap but not the 16 MiB negotiated cap; strictly-short first write, then typed-close read before remainder. |
| 17 §12 2 MiB under negotiated cap | covered-here | `serving_14c_17_catalog_body_cap`; C19, C21, C22; negotiated cap 16 MiB. C19 probe: 2 MiB declaration closes on the HEADER; peer writes one body byte then reads `fed_protocol_violation` before more, because writing the remainder fails with `BrokenPipe`. Smaller accepted negative control uses the **non-refusal acceptance proxy:** no bye plus later exposed call succeeding cannot prove catalog installation. |
| 18 sender wire suppression | covered-here | `serving_14c_18_sender_suppression` (`fed_wire_conformance_surface.rs`); C11: stub advertises 257 tools (no stub-side cap), exposed via profile after same-store respawn; C23 probe records **G1=1, G2=1024**, with empty first post-respawn snapshot. Generation advancement is asserted. |
| 18 local health | not-checkable (absent local-health observable in peer rig) | No health channel for the sender suppression reason. |
| 19 pre-commit permit bound | deferred-fault-injection | In-process stuck-fsync cut; ledgered fixture not run, no baseline. |
| 20 budget resize across rekey, wire arm | not-checkable (C16) | No `serving_14c_20_budget_resize` test ships. Live serving-profile reload C16 is absent; respawning destroys the outstanding dispatches, so the peer cannot change serving capacity while they remain held. No 2b wire baseline was measured. |
| 20 budget resize permit property (unit level) | covered-elsewhere | `execution_budget_resize_grandfathers_existing_dispatches` in `crates/fed-module/src/forwarder.rs` checks grandfathered permits, refusal until usage falls below resized capacity, and replacement rather than summing capacities. It is not a peer wire test. |
| 21 N-peer catalog parse bound | not-checkable (absent N-peer harness) | One serving daemon and one scripted peer cannot observe N concurrent peer parses. |
