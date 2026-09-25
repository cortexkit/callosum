# Fed-wire serving conformance coverage

This is the arm-level partition of `docs/fed-wire.md` §14, §14b and §14c from the reviewed campaign spec's `acceptance_sketch`. One disposition appears per row. **Snapshot status:** `conformance_controls.md` confirms C0 and C1, so the precondition blanket does **not** fire. If either becomes unsettled, change *every* `covered-here` row below to `not-checkable` naming that precondition and leave all other classes untouched. The function in the last column is the assigned future test, **not a claim that it already exists or passes**. The additional controls are noted per arm; `not-checkable` names an absent or not-yet-settled control/observable. Revisit these dispositions when control records and tests land. A failed binary/spec comparison is never a missing control.

The five possible dispositions are `covered-here`, `covered-elsewhere`, `deferred-origin`, `deferred-fault-injection`, and `not-checkable`. This snapshot contains no `covered-elsewhere` rows: the assignment does not designate one. In particular, the existing `cross_daemon_call_succeeds_and_unexposed_is_refused` in `crates/fed-module/tests/two_daemon_e2e.rs` is not substituted for a scripted-peer wire arm. `covered-here` identifies the assigned test to be delivered by the other slices, not an already passing test.

Evidence shorthand: **2a** = stub `FAKE_AFT_EVENTS_PATH` `terminal` count; **2b** = shared `modeflip` entered journal count. Baseline **B** means a count captured immediately before the named stimulus; **B₁** means captured after the first call entered; **Bₛ** means captured after setup/settlement/holds. A zero-dispatch assertion means the named instrument remains at that recorded baseline, not that its absolute count is zero. A ledgered dispatch row always uses **2b**, not 2a. Wire results use channel 1, store after child exit channel 3, and local consumer re-export channel 4. No absent-frame claim is proved by timeout silence. Deferred and intrinsically not-checkable rows have no executed dispatch stimulus or measured baseline.

## §14 — phase-1 checklist

| ID / arm | Disposition | Assigned test / required controls / evidence |
| --- | --- | --- |
| 1 wire success | covered-here | `serving_smoke_handshake_and_exposed_call` (`fed_wire_conformance_smoke.rs`); 2a `terminal` B → B+1. |
| 1 WAN path | not-checkable (absent WAN observable: direct TCP rig only) | No WAN path in the scripted-peer rig. |
| 1 audit row | covered-here | `serving_smoke_handshake_and_exposed_call` (`fed_wire_conformance_smoke.rs`); audit predicate additionally needs C10, channel 3 after child exit. |
| 2 wire refusal | covered-here | `serving_14_2_not_exposed` (`fed_wire_conformance_refusals.rs`); 2a `terminal` remains B. **Loopback→dispatch proxy:** no new stub entry cannot detect a loopback frame dropped before target dispatch. |
| 2 audit row | covered-here | Audit predicate additionally needs C10; planned `serving_14_2_not_exposed`, channel 3. **Loopback→dispatch proxy:** unchanged 2a `terminal` baseline B cannot detect a loopback frame dropped before dispatch. |
| 3 snapshot omits hidden | covered-here | `serving_14_3_snapshot_omits_hidden` (`fed_wire_conformance_refusals.rs`), wire catalog. |
| 3 origin re-export | deferred-origin | Requires origin local-consumer re-export. |
| 4 keepalive-loss partition | deferred-origin | Origin reaper and local consumer outcome. |
| 5 deterministic/simultaneous dial | deferred-origin | Callosum must originate the dial. |
| 6 local without transmission | deferred-origin | Origin cap enforcement. |
| 6 on-wire oversize | covered-here | `serving_14_6_onwire_oversize` (`fed_wire_conformance_refusals.rs`); also C22 for negotiated cap; typed-close partial-write/read oracle. |
| 7 changed-provides freshness | not-checkable (C9) | `serving_14_7_catalog_freshness` (`fed_wire_conformance_budget.rs`); also C9 for changed-provides restart. |
| 8 unknown feature | covered-here | `serving_14_8_cross_version` (`fed_wire_conformance_refusals.rs`); later distinct exposed call succeeds. |
| 8 unknown hello field | covered-here | `serving_14_8_cross_version`; also C21 for caller-authored hello; later distinct exposed call succeeds. |
| 8 version mismatch | covered-here | `serving_14_8_cross_version`; also C21 for caller-authored hello; typed bye, not EOF/silence. |
| 8 unknown frame type | covered-here | `serving_14_8_cross_version`; also C21 for post-hello frame; later distinct exposed call succeeds. |
| 9 effect-id discipline | deferred-origin | Origin sequence reservation and restart. |
| 10 packet-capture plaintext | not-checkable (absent packet-capture observable) | No capture of outer records/Noise ciphertext. |
| 11 in-flight duplicate | not-checkable (C3) | `serving_14_11_inflight_duplicate` (`fed_wire_conformance_dedup.rs`); also C2, C3, C21, C22; 2b entered remains B₁ after the first call entered. **Loopback→dispatch proxy:** an unchanged 2b count cannot see a loopback frame that dies before fixture entry. |
| 11 settled replay | covered-here | `serving_14b_6_fence_dedup` (`fed_wire_conformance_dedup.rs`); also C2, C22; exact recorded terminal, 2b entered remains Bₛ after settlement. **Loopback→dispatch proxy:** unchanged 2b cannot see a frame dropped before fixture entry. Settled replay follows §14b 6/§14c 12, not §14 11's conflicting duplicate code. |
| 12 redial (a), TCP connect | covered-here | `serving_14_12_removed_key_redial` (`fed_wire_conformance_budget.rs`); TCP connection succeeds on respawn. |
| 12 redial (b), still-pinned key | covered-here | `serving_14_12_removed_key_redial`; still-pinned key completes Noise IK and hello. |
| 12 redial (c), removed key | not-checkable (C0: absent pre-msg2 response-byte distinction) | `serving_14_12_removed_key_redial`; C0's current initiator failure reports no byte count, so EOF/zero response bytes before msg2 cannot be distinguished from partial msg2. |
| 12 live teardown | not-checkable (C16) | `serving_14_12_removed_key_redial`; also C16 hot reload. |
| 12 re-export GOODBYE | not-checkable (C16) | `serving_14_12_removed_key_redial`; also C16 hot reload; re-export GOODBYE on local consumer channel 4. |
| 13 stopped/absent module | covered-here | `serving_14_13_sanitized_and_strict_json` (`fed_wire_conformance_refusals.rs`); `fed_target_unavailable`, path denylist; 2a `terminal` remains B. |
| 13 strict JSON, headers | covered-here | `serving_14_13_sanitized_and_strict_json`; duplicate keys, non-finite numbers, 200-deep nesting; §5.0 outcome per class and valid-input negative control; 2a `terminal` remains B for each refused call. |
| 13 strict JSON, catalog bodies | covered-here | `serving_14_13_sanitized_and_strict_json`; also C21; three §5.0 fuzz classes and valid-input negative control. |
| 13 strict JSON, call bodies | covered-here | `serving_14_13_sanitized_and_strict_json`; three §5.0 fuzz classes and valid-input negative control; 2a `terminal` remains B for each refused call. |

## §14b — phase-2 checklist

| ID / arm | Disposition | Assigned test / required controls / evidence |
| --- | --- | --- |
| 1 surface and cross-axis name | covered-here | `serving_14b_1_surface_discrimination` (`fed_wire_conformance_surface.rs`); also C8, C12, C22 (`mgmt-v1` asserted). Tool dispatch scored on 2a `terminal` B → B+1; refused management call leaves its recorded 2a baseline unchanged. |
| 2 r3-shaped call | covered-here | `serving_14b_2_r3_compat` (`fed_wire_conformance_surface.rs`); non-effects session; 2a `terminal` B → B+1. |
| 2 unknown surface | covered-here | `serving_14b_2_r3_compat`; also C21 for authored header; `fed_bad_call`, surviving session and valid-surface negative control; 2a `terminal` remains B for refusal. |
| 2 missing mutating | covered-here | `serving_14b_2_r3_compat`; also C22 to assert `effects-v1` before stimulus. |
| 3 feature gating | deferred-origin | Origin sends feature-gated vocabulary. |
| 4 origin WAL ordering | deferred-fault-injection | In-process origin crash cut. |
| 5 serving WAL ordering | deferred-fault-injection | In-process serving crash cuts. Ledgered fixture 2b is not run; no baseline exists. |
| 6 origin settlement | deferred-origin | Origin's ambiguous-row disposition; no serving journal stimulus/baseline. |
| 6 recorded re-send | covered-here | `serving_14b_6_fence_dedup` (`fed_wire_conformance_dedup.rs`); also C2, C22; 2b entered remains Bₛ after terminal settlement; byte-identical terminal. |
| 6 fenced unseen seq | covered-here | `serving_14b_6_fence_dedup`; also C2, C22; record floor F, settle W, send F < S < W; 2b entered remains Bₛ after W settlement. |
| 6 new incarnation | covered-here | `serving_14b_6_fence_dedup`; also C2, C22; 2b entered baseline Bₛ after old incarnation settlement, record new-incarnation dispatch relative to Bₛ and old-incarnation retry unchanged from its own post-dispatch baseline. |
| 6 expired floor | covered-here | `serving_14b_6_fence_dedup`; also C6, C21, C22 for retention and watermark KEEPALIVE; 2b entered remains Bₛ after floor establishment. |
| 7 watermark semantics | deferred-origin | Destination-scoped origin settlement/pruning; no serving journal stimulus/baseline. |
| 8 origin-lane ordering | deferred-origin | Origin mutating lane across rekey; no serving journal stimulus/baseline. |
| 8 serving mutating-false re-send | covered-here | `serving_14b_6_fence_dedup`; also C2, C22; 2b entered remains Bₛ after ledgered settlement; same effect id with `mutating:false` is dedup-blocked. |
| 9 ledgered deadline honesty | deferred-origin | Origin waiter and reconciliation; no serving journal stimulus/baseline. |
| 10 origin role fidelity | deferred-origin | Origin re-export of management/mixed module. |
| 10 wire role fidelity | not-checkable (absent serving-side wire observable) | No role-fidelity predicate on this peer's wire channel. |
| 11 origin not_sent | deferred-origin | Origin send-log settlement; no serving journal stimulus/baseline. |
| 11 byte quota | not-checkable (C3) | `serving_14b_11_ledger_quota` (`fed_wire_conformance_budget.rs`); also C2, C3, C5, C21, C22; 2b entered remains Bₛ after held admissions for the refused call, not `fed_busy`. |
| 11 count quota | not-checkable (C3) | `serving_14b_11_ledger_quota`; also C2, C3, C17, C21, C22; 2b entered remains Bₛ after held admissions for the refused call. |
| 11 watermark frees quota | covered-here | `serving_14b_11_ledger_quota`; also C6, C18, C21, C22; 2b entered Bₛ after initial settlements, then record a new baseline after watermark before scoring the next ledgered admission. |
| 12 body_omitted | covered-here | `serving_14b_12_effect_status` (`fed_wire_conformance_budget.rs`); also C2, C21, C22; 2b entered remains Bₛ after session-1 settlement while session 2 queries its outcome. |
| 12 busy rate | covered-here | `serving_14b_12_effect_status`; also C2, C13, C21, C22; 2b entered remains Bₛ after setup while querying `effect_status`. |
| 12 coalescing | not-checkable (C14) | `serving_14b_12_effect_status`; also C2, C14, C21, C22; 2b entered remains Bₛ after setup while querying `effect_status`. |

## §14c — r6 exactly-once checklist

| ID / arm | Disposition | Assigned test / required controls / evidence |
| --- | --- | --- |
| 1 epoch honesty | deferred-origin | Origin classification after serving-store recreation; no serving journal stimulus/baseline. |
| 2 epoch before busy | deferred-origin | Origin classification of mismatched epoch; no serving journal stimulus/baseline. |
| 3 non-settling advisories | deferred-origin | Origin watermark and mutating gate; no serving journal stimulus/baseline. |
| 4 ambiguous dispatch | deferred-fault-injection | In-process dispatch-task failure; ledgered fixture not run, no baseline. |
| 5 omitted-body replay | deferred-origin | Origin incomplete-row reconciliation; no serving journal stimulus/baseline. |
| 6 pure-call floor | covered-here | `serving_14c_6_pure_call_floor` (`fed_wire_conformance_budget.rs`); also C6, C21, C22; `stub_echo` `mutating:false`, **2a** `terminal` remains B before stimulus (not 2b). |
| 7 regression tripwire | deferred-origin | Origin poison and health on rollback; no serving journal stimulus/baseline. |
| 8 first-connect barrier | deferred-origin | Origin restart reconciliation; no serving journal stimulus/baseline. |
| 9 recovery owns settlement | deferred-origin | Origin outbound waiter; no serving journal stimulus/baseline. |
| 10 reclassification | not-checkable (absent scripted-peer origin re-export observable) | Requires an origin catalog consumer under the reclassification procedure. |
| 11 tombstone fail-closed | not-checkable (absent tombstone-append failure/startup observable) | No durable append failure or startup replay harness. |
| 12 dedup at capacity | not-checkable (C3) | `serving_14c_12_dedup_at_capacity` (`fed_wire_conformance_dedup.rs`); also C2, C3, C21, C22; 2b entered remains Bₛ after holds and recorded effect while exact terminal replays. |
| 13 cross-session budget | not-checkable (C4) | `serving_14c_13_cross_session_budget` (`fed_wire_conformance_budget.rs`); also C2, C3, C4, C21, C22; 2b entered N, completed 0 during hold, refused new admission leaves entered at recorded Bₛ = N. |
| 14 permit at bound | not-checkable (C3) | `serving_14c_14_permit_at_bound` (`fed_wire_conformance_budget.rs`); also C2, C3, C7, C21, C22; 2b entered Bₛ at advisory, subsequent successful acquisition increases entered exactly once from Bₛ. |
| 14 post-advisory ordering | not-checkable (C3) | `serving_14c_14_permit_at_bound`; also C2, C3, C7, C21, C22; 2b entered Bₛ after bound, later distinct call advances Bₛ → Bₛ+1; no second terminal for bound id before that call's terminal. No silence oracle, no C10 dependency. |
| 14 post-advisory persistence | not-checkable (C3) | `serving_14c_14_permit_at_bound`; also C2, C3, C7, C10, C21, C22; 2b entered Bₛ after bound and no new entry from post-advisory completion; store predicate on channel 3 after exit. |
| 15 busy settles not_sent | deferred-origin | Origin send-log settlement; no serving journal stimulus/baseline. |
| 16 module at-cap accepted | covered-here | `serving_14c_16_catalog_class_a` (`fed_wire_conformance_surface.rs`); also C21. **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation; where C20 exists, also inspect channel 4. |
| 16 module N+1 refused | covered-here | `serving_14c_16_catalog_class_a`; also C21; whole-snapshot refusal. |
| 16 module drop-filter accepted | covered-here | `serving_14c_16_catalog_class_a`; also C21 and the §7.2 survivor-counting/drop-filter rule (lines describing entries removed before Class-A counts). **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation. |
| 16 tool at-cap accepted | covered-here | `serving_14c_16_catalog_class_a`; also C21. **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation; where C20 exists, also inspect channel 4. |
| 16 tool N+1 refused | covered-here | `serving_14c_16_catalog_class_a`; also C21; whole-snapshot refusal. |
| 16 tool drop-filter accepted | covered-here | `serving_14c_16_catalog_class_a`; also C21 and the §7.2 survivor-counting/drop-filter rule (lines describing entries removed before Class-A counts). **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation. |
| 16 ops at-cap accepted | covered-here | `serving_14c_16_catalog_class_a`; also C12, C21, C22 (`mgmt-v1` asserted). **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation; where C20 exists, also inspect channel 4. |
| 16 ops N+1 refused | covered-here | `serving_14c_16_catalog_class_a`; also C12, C21, C22; whole-snapshot refusal. |
| 16 ops drop-filter accepted | covered-here | `serving_14c_16_catalog_class_a`; also C12, C21, C22 and the §7.2 survivor-counting/drop-filter rule. **Non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding does not prove snapshot installation. |
| 16 prior provider state after refusal | covered-here | `serving_14c_16_catalog_class_a`; also C20, channel 4 after N+1 refusal. |
| 17 declared over negotiated cap | covered-here | `serving_14c_17_catalog_body_cap` (`fed_wire_conformance_surface.rs`); also C21, C22; strictly-short first write, then typed-close read before remainder. |
| 17 §12 2 MiB under negotiated cap | not-checkable (C19) | `serving_14c_17_catalog_body_cap`; also C19, C21, C22, negotiated cap ≥ 2 MiB and quoted §12 predicate; full body write then typed-close read. Smaller accepted negative control uses the **non-refusal acceptance proxy:** no bye plus later distinct exposed call succeeding cannot prove catalog installation. |
| 18 sender wire suppression | not-checkable (C11) | `serving_14c_18_sender_suppression` (`fed_wire_conformance_surface.rs`); also C11 and C23 probe; G2 > G1 on same-store respawn is an assertion, not a missing-control escape. |
| 18 local health | not-checkable (absent local-health observable in peer rig) | No health channel for the sender suppression reason. |
| 19 pre-commit permit bound | deferred-fault-injection | In-process stuck-fsync cut; ledgered fixture not run, no baseline. |
| 20 budget resize across rekey | not-checkable (C4) | `serving_14c_20_budget_resize` (`fed_wire_conformance_budget.rs`); also C2, C3, C4, C21, C22; 2b entered Bₛ = O held entries after first session; each refused acquisition leaves that baseline unchanged; after k completions successful acquisitions advance from newly recorded Bₛ by `max(0, M − (O − k))`. |
| 21 N-peer catalog parse bound | not-checkable (absent N-peer harness) | One serving daemon and one scripted peer cannot observe N concurrent peer parses. |
