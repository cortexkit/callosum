# fed-wire — the InterSUBC peer protocol (v1 draft)

**Status:** r3 — GATED (adversarial Oracle pass: 13 findings folded in r2; broker gate PASS with 3 pins folded here: subscription-class calls refused at origin in phase 1, origin-minted deadline from `default_deadline_ms`, header wording). This is the implementation contract for phase 1.
**Owner:** FED (subc-federation). **Normative parents:** `subconscious/docs/subc-federation-design.md` v4.1 (locked decisions), `docs/charter.md` (phase-1 scope).
**Scope:** the wire protocol between two fed-modules over the WAN: Noise IK session establishment, catalog exchange, tool-call forwarding, keepalive/partition. Phase-1 surface only; phase-3 ledger ops get reserved type space and a negotiation mechanism, not definitions.

Conventions: MUST/SHOULD/MAY per RFC 2119. "Origin" = the side forwarding a local consumer's call out; "serving" = the side executing it against its local subc. Every session is bidirectional — each side is origin for its own outbound calls and serving for the peer's.

---

## 1. Invariants (inherited, restated as wire obligations)

- **I1 — sole WAN endpoint.** The fed-module is the only process that binds a non-loopback socket, and only the profile's `listen_addr`. subc-core on both machines is untouched and loopback-only.
- **I2 — fail-closed pre-auth.** Until a Noise session is established with a *pinned* peer static key, inbound bytes produce **no** response of any kind on failure: no error frame, no TCP RST timing oracle beyond close, no log line containing attacker-controlled bytes. Drop and close.
- **I3 — opaque bodies.** Tool-call argument bodies cross the wire as opaque bytes. The fed-module parses exactly one thing out of a call body — the v1 tool-call contract's routing fields (§8.3) — for exposure enforcement, and never interprets, logs, or persists arguments or results.
- **I4 — no key material or bodies in logs.** Static/ephemeral/session keys, handshake material, and tool bodies never appear in logs or error messages at any level.
- **I5 — identity from the session, never from the message.** Any peer-identity-bearing decision (exposure policy, namespace, effect-id origin, audit) uses the Noise-authenticated static key of the session the message arrived on. A message field claiming an identity is never trusted.
- **I6 — address-agnostic transport.** Peer addresses come from the profile only; nothing in the protocol assumes RFC1918 vs public, hostname vs IP, or same-LAN. WAN cutover is config.

---

## 2. Outer transport

- TCP. The dialer connects to the profile's `address` (`host:port`). The listener binds `listen_addr`.
- The TCP stream carries a sequence of **outer records**: `u32 len (LE) || payload`, where payload is one Noise message (handshake or transport).
  - `len` MUST be ≤ 65535 (the Noise message cap). A record declaring more is a protocol violation: pre-establishment → I2 drop; post-establishment → §12 violation close.
  - All multi-byte integers in fed-wire (outer record len, inner frame lens) are **little-endian** — one rule, matching the subc envelope both implementations already speak. fed-wire is deliberately not NoiseSocket-compatible.
- No plaintext protocol bytes ever cross the TCP stream except outer record lengths and Noise handshake messages themselves. There is no plaintext hello, banner, or version probe: version binding is in the prologue (§3.2).

### 2.1 Roles: who dials

- The profile designates the dialer: a peer entry with an `address` is dialed; a peer entry without one is awaited on `listen_addr`.
- If **both** sides have each other's address, the side with the **lexicographically lower 32-byte static public key** (byte-wise comparison) is the dialer. Both sides compute this identically; no negotiation.
- **Reconnect ownership:** the dialer redials with exponential backoff (initial 1 s, cap 60 s, ±20 % jitter, unbounded attempts). The responder never dials.
- **Simultaneous dial** (both dialed anyway, e.g. after a config change): if two established sessions exist for the same peer static key and **neither is a rekey replacement** (§3.5), both sides keep the session whose **Noise initiator has the lower static public key** and close the other with `bye {code:"fed_duplicate_session"}`. Deterministic on both ends; no thrash. Session-precedence rules are exactly two and disjoint: simultaneous-dial convergence uses this lower-initiator-pubkey rule; rekey replacement uses §3.5 (the replacement session the dialer created supersedes the session it replaces). "Newest" is never a criterion.

## 3. Noise session

### 3.1 Pattern and parameters

- **`Noise_IK_25519_ChaChaPoly_BLAKE2s`** via the `snow` crate. IK: the initiator knows the responder's static key ahead of time (from the profile) and authenticates it in the handshake; the initiator's static is transmitted encrypted in message 1.
- Handshake messages carry **no application payload** (empty payloads in msg1/msg2). IK message 1 is replayable by design until msg2; keeping it payload-free means a replayed msg1 yields the attacker nothing and triggers no side effects. Application data starts only after the handshake completes (§5).

### 3.2 Prologue

```
prologue = "subc-fed/1" (ASCII, 10 bytes, no NUL)
```

Binds the outer protocol identity + version into the handshake hash: a peer speaking a different outer version (or a different Noise-using protocol reusing the same keys) fails the handshake cryptographically. Outer version bumps (breaking framing changes) change this string; everything else evolves inside the tunnel (§11).

### 3.3 Pinning and pre-auth policy

- The responder learns the initiator's static key while processing msg1. If that key is not in the profile's peer set: **close the TCP connection without sending msg2** (I2). No "unknown peer" error exists on the wire.
- The initiator verifies the responder's static key by IK construction (the handshake cannot complete against a different static). A completed handshake IS mutual authentication against the profile's pinned keys.
- Phase 1 (profile v0, manual key exchange) has **no unknown-key acceptance path at all**: both statics are explicit in both profiles before first contact. The TOFU/verification-code ceremony (design §5.3) belongs to the cloud-introduction tier and is out of scope here; manual pairing is structurally immune to key substitution because the profile file is the out-of-band channel.

### 3.4 Handshake hardening

- **Handshake timeout:** 10 s from TCP accept to handshake completion, else close.
- **Rate limits (responder):** per-source-IP token bucket on msg1 processing — default 6/min, burst 12 — applied **before** the DH work where the implementation allows; over-limit connections are closed unread. Global cap on concurrent half-open handshakes: 32; excess accepts are closed immediately.
- **Pre-auth memory bound:** at most one outer record buffer (≤ 64 KiB + 4) per half-open connection. Nothing is allocated per unauthenticated remote identity.
- Residual (documented, accepted for phase 1): IK requires the responder to do DH on msg1 to identify the initiator, so a flood forces some crypto work. WireGuard-style stateless cookies are a phase-4 (relay) item; the rate limiter is the phase-1 answer.

### 3.5 Session lifetime and rekey

- Noise transport nonces give per-message anti-replay within a session; sessions never resume — every (re)connect is a full handshake with fresh ephemerals, so cross-session replay is structurally impossible.
- **Rekey = new session.** The dialer initiates a fresh handshake when a session reaches **2^32 transport messages sent** or **24 h age**, whichever first. Make-before-break: new session established → the old session enters **draining**, the new session is **primary**.
- **Session states (normative).** At most one session per peer key is *primary*; a *draining* session MAY carry only: `keepalive`, `bye`, and `call`/`call_frame`/`call_cancel` frames for effects **already admitted on that session**. All other traffic (new calls, `catalog`, `hello`) belongs to the primary. A frame outside a draining session's allowance, or a `call_frame` for an effect that was admitted on a different session, is a protocol violation (§12). In-flight effects always settle on the session they started on. A draining session closes when its effects settle or after ≤ 60 s, whichever first, with `bye {code:"fed_rekey"}`.
- **Responder-side rekey pressure:** the message threshold is tracked per side on its own send counter. The responder cannot dial, so when *its* send counter reaches the threshold it sends `bye {code:"fed_rekey_needed"}`; the dialer treats that as a rekey trigger (establish replacement, then drain) rather than a failure.
- A responder MUST tolerate **2** concurrent established sessions per pinned peer key (rekey overlap, simultaneous dial). A third concurrent handshake from the same key is refused (close after handshake, `bye {code:"fed_duplicate_session"}`).
- Hard backstop: a session whose send nonce would exceed 2^48 is closed immediately (never approached if rekey works; fail-loud if it doesn't).

## 4. Peer identity and fingerprints

- Peer identity = the 32-byte X25519 static public key. Display names are cosmetic.
- **Fingerprint** (drives the `fed:` namespace): lowercase hex of the **first 16 bytes (128 bits) of SHA-256(static public key bytes)** — 32 hex chars. 128 bits keeps second-preimage work out of reach; module-id length stays sane.
- Namespace: a peer's modules re-export locally as `fed:<fingerprint>:<remote module_id>` under the P2 `fed:` prefix reservation. The colon in module ids is reserved to this scheme; remote module ids containing `:` are rejected at catalog translation (§7.3).

Test vector:

```
static pubkey (hex): 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
sha256:              ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9
fingerprint:         ae216c2ef5247a3782c135efa279a3e4
module id example:   fed:ae216c2ef5247a3782c135efa279a3e4:aft
```

## 5. Inner framing: fed-frames

The decrypted payloads of a session's transport messages concatenate, in order, into one **logical byte stream** per direction (Noise messages are an ordered, lossless pipe over TCP). Fed-frames are parsed from that stream; a fed-frame may span any number of Noise messages and Noise message boundaries carry no meaning.

```
fed-frame:
  u32 header_len   (LE; MUST be ≤ 65536)
  header           header_len bytes, UTF-8 JSON object
  u32 body_len     (LE; MUST be ≤ negotiated max_body_bytes, §6)
  body             body_len bytes, opaque
```

- The header is a JSON object with a required string field `"type"` (§5.0's depth cap is the nesting bound; `effect` is a nested object). Unknown **fields** in a known type are ignored (additive evolution). Unknown **types** are ignored entirely (§11 makes "unknown type that needed an answer" unreachable).
- JSON over a binary sub-layer is deliberate: headers stay human-debuggable and weak-agent-parseable; bodies stay raw bytes (no base64 tax on tool payloads).
- `header_len > 65536` or `body_len > negotiated cap` from an authenticated peer is a **protocol violation** (§12): both caps are known to the sender, so an oversize declaration is never legitimate. The receiver MUST NOT buffer past either cap.
- Body content depends on type: JSON for `catalog`, opaque relay bytes for `call`/`call_frame`, empty otherwise (a nonzero `body_len` on a bodyless type is a protocol violation).

### 5.0 Strict JSON (normative for all fed-parsed JSON)

Everywhere the fed layer parses JSON — fed-frame headers, `catalog` bodies, the §8.3 call-body parse — the parser MUST enforce: UTF-8; top level is an object; **duplicate member names at any object level are rejected**; numbers are finite; nesting depth ≤ 128. A document failing any of these is a protocol violation for headers/catalogs, `fed_bad_call` for call bodies. This kills the JSON-parser-divergence class (duplicate-key smuggling, NaN, deep-nesting stack abuse) at the door rather than per-feature. It applies only to what the fed layer itself parses — relayed opaque bytes (call results, module errors) are untouched.

All JSON integers in fed headers/bodies MUST be non-negative integers < 2^53 (safe-integer range — weak-agent and JS-parser compatible). Out-of-range or wrong-typed values in a known field are a protocol violation, not a value to clamp.

**Header schemas are binding:** for each type in §5.1, the fields named in this spec are required with exactly the stated types (`effect.incarnation` = UUID-format string, `effect.seq` = safe integer, `k` ∈ the enumerated set, `deadline_ms` = safe integer, etc.). A known-type header missing a required field or failing a type/range check is a protocol violation (§12) — never a guess, never a default.

### 5.1 Type registry (v1)

| type | direction | body | purpose |
|---|---|---|---|
| `hello` | both, first message | none | version/feature/limit negotiation (§6) |
| `bye` | both | none | graceful close / typed close reason |
| `keepalive` | both | none | liveness (§9) |
| `catalog` | both | JSON | exposed-catalog snapshot (§7) |
| `call` | origin → serving | opaque | tool-call forward (§8) |
| `call_frame` | serving → origin | opaque | response/error/progress relay (§8) |
| `call_cancel` | origin → serving | none | best-effort cancel (§8.6) |

Reserved type names (MUST NOT be reused for anything else): `effect_status`, `ledger.*` (phase-3 at-most-once), `relay.*` (phase 4), `leaf.*` (phase 5).

## 6. hello — negotiation

The **first fed-frame in each direction MUST be `hello`**; any other type first is a protocol violation. Both sides send hello immediately on handshake completion (no request/response ordering; the exchange is symmetric).

```jsonc
{
  "type": "hello",
  "versions": [1],                 // inner protocol versions supported
  "features": [],                  // capability strings; v1 baseline = []
  "max_body_bytes": 16777216,      // largest fed-frame body this side will accept
  "max_in_flight": 64,             // concurrent inbound calls this side will serve
  "keepalive_interval_ms": 15000,  // this side's own send cadence when idle
  "incarnation": "6f0a…-uuid",     // origin incarnation (§8.2)
  "device_name": "alex-laptop"     // display only, never trusted for anything
}
```

- **Version:** effective inner version = highest common entry of both `versions`. No common version → `bye {code:"fed_version_unsupported"}` + close (post-auth, so a typed error is safe — no oracle concern).
- **Features:** capability-gated evolution, like subc's `control_ops`. A sender MUST NOT emit a non-v1-baseline type or field unless the peer advertised the governing feature. Phase 3 introduces `"ledger"` here rather than a version bump. Unknown feature strings are ignored.
- **Limits:** effective `max_body_bytes` for each direction = the **receiver's advertised value** (sender enforces the peer's cap on send; receiver enforces its own on receive — the two views agree by construction). Same rule for `max_in_flight`. Defaults: 16 MiB, 64. Both are profile knobs per peer (§13); a sender with a payload over the peer's cap fails the call locally with `fed_body_too_large` — it MUST NOT transmit it.
- **Valid ranges (hello is rejected outside them):** `max_body_bytes` ∈ [4096, 2^32−1]; `max_in_flight` ∈ [1, 4096]; `keepalive_interval_ms` ∈ [1000, 60000]; `versions` non-empty, ≤ 16 entries; `features` ≤ 64 entries; `incarnation` a UUID-format string; `device_name` ≤ 256 bytes. A hello outside these bounds gets `bye {code:"fed_limits_unsupported"}` + close — a peer advertising a 10^15 ms keepalive is asking to be unreapable, and the answer is no.
- Until both hellos are processed, only `hello` may be sent. Calls/catalog before negotiation completes are a protocol violation.

## 7. Catalog exchange

### 7.1 Snapshot on establish, snapshot on change

- Immediately after hello exchange, each side sends a full `catalog` snapshot of its **exposed** surface. Every subsequent local change (module up/down, provides change, exposure/profile change) triggers a fresh **full snapshot** — no incremental diff protocol; catalogs are small and full-replace eliminates the sync-drift bug class.
- Header: `{"type":"catalog", "generation": N}`. `generation` is a safe integer, monotonically increasing per **incarnation** across all snapshots — **persisted in the managed store alongside the incarnation uuid** (same block-reservation scheme as `seq`, §8.2), so it survives process restarts. Without persistence, a restarted sender would re-issue low generations under its unchanged incarnation and every snapshot would be discarded as stale. Body (JSON):

```jsonc
{
  "modules": [
    {
      "module_id": "aft",              // bare local id; MUST NOT contain ':'
      "module_version": "0.39.2",
      "concurrency": "module_managed", // serial | module_managed | stateless_parallel
      "tools": [
        {
          "name": "read",
          "description": "…",           // optional
          "execution_mode": "pure",     // pure | mutating | unfenceable
          "schema": { /* JSON schema, verbatim */ }
        }
      ]
    }
  ]
}
```

- A receiver applies a snapshot iff `generation` exceeds the last applied generation for the peer's current incarnation; an unseen incarnation (peer's store was recreated) resets the expectation and any generation is accepted as the new baseline. Stale generations are ignored silently.
- **Identifier validation (receiver, during §7.2 filtering):** `module_id` and tool `name` MUST be 1–128 bytes of printable ASCII excluding `:` and whitespace; entries failing this are dropped (module or tool respectively). **Duplicate `module_id`s in one snapshot, or duplicate tool names within one module, reject the whole snapshot** (protocol violation — a duplicate is never a legitimate encoding and last-wins/first-wins splits would let two implementations expose different surfaces from the same bytes).

### 7.2 Exposure filtering — both directions

- **Before send (serving side of the future calls):** the snapshot contains **only** tools present in the profile's exposure allowlist for that peer, only modules with ≥ 1 exposed tool, and — phase 1 — only `ToolProvider` tools (ManagementSurface ops are never exported in v1). The unexposed surface is not merely refused at call time; it is **invisible**.
- **Before typed decode (receiving side):** the body is handled as a **raw JSON document** (design §6.5). The receiver filters and translates — drops unknown fields, unknown `execution_mode`/`concurrency` values (dropping the whole tool / module respectively), tools with non-string names, module ids containing `:` — and only then constructs the typed local `ModuleManifest` it HELLOs into its subc. A newer peer's vocabulary cannot fail a closed-enum decode because the closed enums are only ever built from the filtered document.

### 7.3 Local re-export (behavioral requirements on the receiver)

- One loopback provider connection per (peer, remote module), module id `fed:<fp>:<module_id>`, one HELLO each, under the P2 `fed:` prefix reservation (owner nonce = the fed-module's own launch nonce).
- `concurrency` is copied through (role fidelity). `trust_tier` on the re-exported manifest is **locally decided**: v0 stamps `untrusted` (conservative; a phase-2 profile knob may raise it). The remote's own trust claims are never copied.
- Snapshot diff against current state: new module → connect + HELLO; removed module → GOODBYE + close that connection (consumers get connection-granular GOODBYE); provides-list change → P1 `catalog.update` on that module's connection; a change to a P1-frozen field (`concurrency`) → drain + re-HELLO that connection (P1 would reject it, by design).

## 8. Tool-call forwarding

### 8.1 call

Header:

```jsonc
{
  "type": "call",
  "effect": { "incarnation": "6f0a…-uuid", "seq": 4711 },
  "module": "aft",            // bare remote module id (serving side's local id)
  "deadline_ms": 300000       // relative budget from serving-side receipt
}
```

Body: the tool-call request body from the origin's loopback provider route, forwarded per §8.3.

- `deadline_ms` is always **minted by the origin** from the per-peer profile knob `default_deadline_ms` (default 300 000; §13) — the local loopback wire carries no deadline from the consumer, so the origin is the only place the number can come from. The serving side enforces it per §8.4.
- **Subscription-class calls are out of scope in phase 1.** The origin fed-module forwards only unary route usage; a local consumer's subscribe-style request (held-open stream) on a `fed:*` route is refused at the origin with `fed_bad_call` (`message: "subscriptions are not federated in v1"`), never forwarded. Rationale: a held-open call would occupy a serving-side in-flight slot until terminal, so N subscriptions would silently exhaust `max_in_flight` and starve every subsequent call with `fed_busy`; refusing at the origin makes the limitation a typed, immediate behavior instead of a remote capacity surprise. A later phase that federates subscriptions will introduce it as a `features` entry with its own flow control.

### 8.2 effect — end-to-end correlation (full v4 §6.1 shape, day one)

- `effect_id = (origin_static_pubkey, incarnation, seq)`. The wire carries `incarnation` + `seq`; the **origin pubkey component is always bound from the authenticated session** (I5) — a claimed-origin field does not exist, so forging another origin's ids is structurally impossible.
- `incarnation`: UUID v4 (lowercase, hyphenated), minted when the fed-module's managed store is created and persisted in it. Store loss/recreation mints a new incarnation — post-loss ids can never collide with pre-loss ids.
- `seq`: monotonic per incarnation, across all peers. JSON number; MUST be < 2^53 (fail-loud abort if ever approached). **Block reservation** keeps it durable without per-call fsync: the origin persists a reservation high-water in blocks of 1024, mints from RAM within the reserved block, and on restart skips to the next unreserved block — seq can never regress within an incarnation even after a crash that loses in-memory state.
- Phase 1 mints and transports effect ids; it keeps **no send-log and no dedup ledger** (phase 3 adds tables, not wire). The serving side treats `effect` as an opaque correlation key with one phase-1 uniqueness duty, scoped **per authenticated peer, across all of that peer's concurrent sessions** (not per session — rekey overlap must not open a duplication window): a `call` whose `effect` equals one currently in flight, or one of the peer's most recent 4096 settled effects (bounded in-memory ring, not a durable ledger), is refused with `fed_duplicate_effect` and **never dispatched**. A correct origin never re-sends an effect id (phase 1 has no re-send path at all), so a duplicate is always a peer bug or replay attempt; refusing it fail-loud costs nothing and closes the duplication hole until the phase-3 ledger provides real dedup-with-recorded-outcome.

### 8.3 Exposure enforcement — parse, check, re-serialize (normative)

The tool name lives **inside** the body (the v1 provider tool-call contract: `{ "name", "arguments", "progress_token"? }`). A separate tool field in the fed header would create a check-vs-use split (header says `read`, body says `bash`). Therefore:

1. The serving side parses the body under the §5.0 strict-JSON rules into the typed v1 tool-call contract — `name` (string), `arguments` (object), optional `progress_token`, plus a flatten-map that preserves unknown fields. A body that fails strict parsing (including duplicate keys at any level) → `fed_bad_call` error frame, nothing forwarded.
2. The exposure check runs against the **parsed** `name` + the profile allowlist for the session's peer (checked per call, against the *current* profile — a catalog snapshot the peer holds is never an authority for what is exposed now).
3. Not allowed → `fed_not_exposed` error frame. **The call must not touch local subc in any way** (no route open, no frame) — the charter's refusal acceptance is asserted at this boundary.
4. Allowed → the serving side **re-serializes the parsed object** and forwards those canonical bytes on the loopback route. The checked object and the executed object are the same value by construction. Defense in depth with §5.0: strict parsing already rejects duplicate keys outright, and re-serialization guarantees that even a parser bug that let a divergent document through cannot ship bytes that differ from what was checked.
5. `module` not in the current exposed set for that peer → `fed_unknown_module`. A tool that was exposed but has since vanished from the local module's provides-list is **not** the fed layer's problem: the call forwards and the module's own typed error passes through verbatim (P1 semantics, same as local behavior).

### 8.4 Serving-side execution context

- The serving fed-module opens (or reuses) a loopback consumer route per (peer, module) with:
  - `BindIdentity` = **profile-authored, in full** (project_root, harness, session) from the peer's profile entry. Nothing identity-like from the wire is consulted (design §5.4). Recommended harness convention: `fed:<fingerprint>` (the AFT-side allowlist admission for the `fed:` class is a phase-2 coordination item; profile v0 may set any harness its local providers accept).
  - `consumer_identity` = the fed-module's own module id + launch nonce, so the local principal is `reserved:<fed-module-id>`.
- Per-call `corr` on that route is allocated locally; the (effect ↔ route corr) mapping is serving-side state, never on the wire.
- `deadline_ms` ∈ [1, 3 600 000] (1 h max — an unbounded deadline pins serving-side state; violation of the range is a §5.0 header-schema violation). It is enforced serving-side from receipt.
- **Terminal-winner rule (normative, race-free):** per effect, the serving fed-module processes settlement events on one serialized path (monotonic clock); the FIRST of {loopback terminal frame arrives, deadline expires, cancel-abort, partition/shutdown} wins and produces the single terminal `call_frame`. Everything after the winner — including a loopback terminal that arrives one tick after a `fed_deadline` was emitted — is dropped for that effect (plus a loopback CANCEL for the abandoned corr when the winner was not the module's own terminal). Two implementations observing the same event order MUST emit the same terminal.
- Audit (design §5.6): every inbound call appends a local audit record — timestamp, peer fingerprint, effect, module, tool name, decision (`allowed` | refusal code), terminal outcome code, duration — hash-chained (each row carries the previous row's hash) in the fed-module's managed store. Arguments and result bodies are never recorded (I3/I4).

### 8.5 call_frame

Header:

```jsonc
{
  "type": "call_frame",
  "effect": { "incarnation": "6f0a…-uuid", "seq": 4711 },
  "k": "response",     // response | error | push | stream_data | stream_end
  "binary": false,     // loopback BINARY flag, relayed verbatim
  "last": true         // loopback LAST flag, relayed verbatim
}
```

Body: the loopback frame body, verbatim (opaque).

- `k:"response"` and `k:"error"` are **terminal** for the effect; anything after a terminal frame for the same effect is ignored. `push` / `stream_data` / `stream_end` are non-terminal relays (progress etc.) and MUST be forwarded in loopback arrival order. Phase-1 conformance requires unary calls (`push*` then one terminal); subscription semantics across the hop are out of scope until a later phase defines them.
- Error taxonomy is two-layer, distinguished by code prefix:
  - **fed-layer typed errors** (minted by a fed-module, `ErrorBody` JSON in the body, codes prefixed `fed_`): `fed_not_exposed`, `fed_unknown_module`, `fed_bad_call`, `fed_body_too_large`, `fed_busy`, `fed_duplicate_effect`, `fed_deadline`, `fed_cancelled`, `fed_target_unavailable` (loopback route died / module down / pre-dispatch failure), `fed_shutdown` (serving side closing), `fed_internal`. Reserved for phase 3: `fed_seq_fenced`, `fed_outcome_expired`, `fed_ambiguous`.
  - **module errors pass through verbatim** — the serving module's `ErrorBody` bytes relay untouched (`k:"error"`, body verbatim), same discipline as subc's verbatim rejection relay. The fed layer never rewrites, wraps, or truncates a module error.
  - **Pre-dispatch local errors are consumed, never relayed.** Verbatim passthrough applies ONLY to errors a module emits on an established route in response to the forwarded call. Failures before dispatch — `route.open`/`route.bind` rejections, subc-minted errors (`target_unavailable`, `module_reloading`, `config_divergence`, …), connection failures — are serving-side local matters: their `ErrorBody.message` can carry local config diffs and paths (subc's verbatim-relay rule exists to put exactly that detail in front of the LOCAL user). The serving fed-module maps them to `fed_target_unavailable` (module down/reloading/unroutable) or `fed_internal` (anything else), logs the detail locally, and sends the remote peer only the sanitized code.
- On the origin side, terminal frames map onto the consumer's standard taxonomy: `fed_deadline` / session loss before terminal → the origin fails the local call as outcome-unknown class; `fed_not_exposed` / `fed_unknown_module` / `fed_bad_call` / `fed_busy` → typed errors relayed to the local consumer verbatim (they are proof of non-execution, i.e. not-sent class).

### 8.6 call_cancel

`{"type":"call_cancel", "effect": {…}}` — best effort. Serving side relays a loopback CANCEL for the mapped corr; the call still settles with a terminal `call_frame` (the module's outcome, or `fed_cancelled` if the serving side aborted it before dispatch). A cancel for an unknown/settled effect is a no-op, never an error.

### 8.7 In-flight limits

- The serving side enforces its advertised `max_in_flight` per peer: an excess `call` is answered immediately with `fed_busy` (typed, retryable-by-caller) and never dispatched.
- The origin side SHOULD apply the peer's advertised limit locally (refuse or queue at its own edge) so `fed_busy` is the exception, not the regulator.

## 9. Keepalive and partition

- Each side sends `keepalive` when it has sent nothing for its own advertised `keepalive_interval_ms` (default 15 000). Keepalives ride **inside** the Noise channel — encrypted, indistinguishable from data on the wire; there is no plaintext ping at any layer.
- **The staleness clock counts ANY completed authenticated inbound frame** (fed-frame fully assembled, or a whole Noise transport message for a partially assembled fed-frame that is making progress within its assembly budget) — a busy session never expires. Staleness window per direction = `3 × peer's advertised keepalive_interval_ms` (§6 range-checks the interval, so the window is bounded to [3 s, 180 s]).
- **Assembly budget (authenticated slow-loris):** a fed-frame, once its first bytes arrive, MUST complete within 60 s, and a peer's total buffered incomplete-frame bytes are capped at `max_body_bytes + 64 KiB + 8` (one maximal frame). Exceeding either is a protocol violation — dripping one byte per keepalive interval holds a buffer open forever otherwise, with the staleness clock happily reset by the drip.
- On staleness expiry, the local reaper is the **authoritative partition classifier** (design §6.2):
  1. Mark the peer partitioned; close the Noise session + TCP.
  2. **Origin duties:** close every loopback **provider** connection for that peer (`fed:<fp>:*`) — subc's connection-granular cleanup delivers deterministic route-GOODBYE to every local consumer; fail every in-flight outbound effect as outcome-unknown class.
  3. **Serving duties:** send loopback CANCEL for every in-flight inbound effect, close the peer's loopback consumer routes, drop (effect↔corr) state.
  4. If this side is the dialer: begin redial backoff (§2.1). On reconnect, hello + full catalog snapshots re-establish everything; effects never resume across sessions in phase 1 (phase-3 reconciliation is exactly the machinery that will).
- `bye` (`{"type":"bye","code":…,"message":…}`) is the graceful variant: receiver stops sending new calls, in-flight effects settle or fail with `fed_shutdown`, then teardown as above without the staleness wait.

## 10. Limits and DoS posture (consolidated)

| bound | default | where |
|---|---|---|
| outer record len | ≤ 65 535 hard | protocol constant |
| fed-frame header | ≤ 65 536 hard | protocol constant |
| fed-frame body | 16 MiB, profile knob, per-direction via hello | negotiated |
| in-flight inbound calls per peer | 64, profile knob, via hello | negotiated |
| handshake timeout | 10 s | constant |
| msg1 rate limit | 6/min, burst 12 per source IP | responder |
| concurrent half-open handshakes | 32 global | responder |
| established sessions per peer key | 2 (rekey/simul-dial overlap only) | both |
| pre-auth memory | 1 outer-record buffer per half-open conn | responder |
| fed-frame assembly timeout | 60 s per frame | both |
| buffered incomplete-frame bytes per peer | max_body_bytes + 64 KiB + 8 | both |
| settled-effect dedup ring per peer | 4096 entries, in-memory | serving |
| deadline_ms | ≤ 3 600 000 | serving |
| session rekey | 2^32 msgs or 24 h | either side (responder signals `fed_rekey_needed`) |

Post-auth resource protection is per-peer and typed (`fed_busy`, `fed_body_too_large`); pre-auth protection is silent (I2).

## 11. Cross-version discipline

- **Outer** (framing, Noise pattern, prologue): breaking change = new prologue string (`subc-fed/2`); old and new cannot complete a handshake, failing closed and early.
- **Inner:** additive-only. New header fields on existing types → ignored by old peers. New types → gated by a `features` entry, so a peer never receives a type it didn't advertise support for; the ignore-unknown-types rule is the backstop, not the mechanism. Breaking body reshape = new type name, never an in-place change.
- The phase-3 ledger (`effect_status`, `ledger.*`, fencing codes) arrives as `features: ["ledger"]` + new types + new tables — zero changes to any v1 message defined here. That non-requirement is the acceptance test for this section.

## 12. Protocol violations (post-auth)

A violation from an **authenticated** peer (oversize declared lengths, non-hello first frame, frames before negotiation, nonzero body on a bodyless type, §5.0 strict-JSON or header-schema failure, duplicate module/tool ids in a catalog, traffic outside a draining session's allowance, frame-assembly budget/buffer-cap breach) is handled fail-loud: best-effort `bye {code:"fed_protocol_violation", message:<what>}`, close session, log (within I4 limits). In-flight effects fail as session loss (§9). Violations are never silently tolerated — an authenticated peer sending garbage is a bug or a compromise, and both must surface. (A duplicate `effect` on a `call` is the one deliberate exception: it gets the typed per-call refusal `fed_duplicate_effect` (§8.2) rather than a session close, because the session's other in-flight effects are innocent.)

## 13. Profile v0 (the config this protocol reads)

```jsonc
{
  "device_key_path": "~/.config/subc/fed-device.key",   // JSON {private_key_hex, public_key_hex}, MUST be 0600 (refused otherwise)
  "listen_addr": "0.0.0.0:7841",                         // omit on a dial-only node
  "peers": [
    {
      "name": "vps-madrid",                              // display only
      "public_key_hex": "…64 hex chars…",                // pinned static key (identity)
      "address": "203.0.113.7:7841",                     // omit if that peer dials us
      "expose": [ { "module": "stub", "tool": "stub_echo" } ],  // structured allowlist; ABSENT/EMPTY = deny-all
      "bind_identity": {                                  // stamped on every call this peer makes here
        "project_root": "/home/alex/fed-scratch",
        "harness": "fed:ae216c2ef5247a3782c135efa279a3e4",
        "session": "fed-peer"
      },
      "max_body_bytes": 16777216,                        // optional overrides
      "max_in_flight": 64,
      "keepalive_interval_ms": 15000,
      "default_deadline_ms": 300000                      // minted on every outbound call (§8.1); range [1, 3600000]
    }
  ]
}
```

- Deny-all default: a peer with no `expose` list can connect, exchange catalogs (receiving an **empty** snapshot from us), and call nothing. `expose` entries are structured objects, not delimited strings — no split-character ambiguity, and both fields are validated against the §7.1 identifier rules at load.
- **Profile load validation (fail-loud at startup):** a peer `public_key_hex` MUST be 64 hex chars decoding to 32 bytes; the profile is REJECTED if any peer key equals this device's own public key (self-peering), duplicates another peer's key, or collides with another peer's **fingerprint**; X25519 low-order/small-subgroup points are rejected (the all-zero shared-secret check `snow` performs is required, not optional). `bind_identity` is required per peer, all three fields non-empty.
- The device private key never leaves `device_key_path` (I4); keygen happens at init (`fed init`), never implicitly.
- Profile reload semantics (hot vs restart) are an implementation decision, not wire; on any exposure change the serving side MUST re-send its catalog snapshot and enforce the new profile on the next call (§8.3's per-call check makes stale-catalog exploitation structurally impossible).
- **Peer removal / key change is immediate revocation:** when a reload removes a peer or changes its pinned key, the fed-module MUST immediately close all sessions for the old key (no `bye` owed — the peer is no longer trusted), tear down every `fed:<fp>:*` loopback provider connection (consumers get GOODBYE), cancel serving-side in-flight effects from that peer, and forget its catalog/generation state. The old key never completes another handshake.

## 14. Conformance checklist (phase-1 gate)

1. **Exposed call succeeds:** laptop agent calls `fed:<vps-fp>:stub` tool over the real WAN path; result returns; audit row `allowed` + terminal outcome on the VPS.
2. **Refusal at the boundary:** call to a non-exposed tool on the same module returns `fed_not_exposed`; assert **zero loopback frames** toward the serving subc for that call; audit row with the refusal code.
3. **Invisible ≠ refused only:** the non-exposed tool never appears in the origin's re-exported catalog.
4. **Keepalive-loss partition:** severing the WAN link (or SIGSTOP on one fed-module) drives the peer's reaper within the staleness window; local consumers of `fed:*` tools observe route-GOODBYE (connection-granular); in-flight calls settle outcome-unknown class.
5. **Deterministic dialer + simultaneous-dial:** both-addresses config converges on one session with the lower-pubkey initiator; no connection thrash over 60 s.
6. **Caps enforced both directions:** a body over the peer cap fails locally without transmission; an on-wire oversize declaration closes the session as a violation.
7. **Catalog freshness:** remote module restart with a changed provides list propagates via snapshot → P1 update; in-flight calls on other modules of that peer are undisturbed.
8. **Cross-version tolerance:** a hello with unknown fields, an unknown feature string, and an unknown frame type is ignored without error; version mismatch closes typed.
9. **Effect-id discipline:** serving side observes strictly increasing `seq` per incarnation across a crash-restart of the origin (block reservation proof); incarnation changes on store recreation; catalog `generation` also survives restart (persisted) — a restarted peer's first snapshot is not discarded as stale.
10. **No plaintext leakage:** packet capture of a full session shows nothing but outer record lengths + Noise ciphertext; no tool names, module ids, or key material on the wire outside the tunnel.
11. **Duplicate effect refused:** a replayed `call` header (same incarnation+seq, in-flight and settled variants) gets `fed_duplicate_effect` with zero loopback frames.
12. **Revocation teardown:** removing a peer from the profile mid-session closes its sessions, GOODBYEs its `fed:*` re-exports, and a redial from the removed key dies pre-msg2 with no response bytes.
13. **Sanitized pre-dispatch errors:** with the serving module stopped, a call returns `fed_target_unavailable` and the wire carries no local path/config detail; fuzz: duplicate JSON keys, non-finite numbers, and 200-deep nesting in headers/catalog/call bodies are rejected per §5.0.

## 15. Wire examples (non-normative)

Keepalive fed-frame, byte-exact:

```
header JSON: {"type":"keepalive"}          (20 bytes)
frame bytes: 14 00 00 00                   u32 LE header_len = 20
             7b 22 74 79 70 65 22 3a 22 6b 65 65 70 61 6c 69 76 65 22 7d
             00 00 00 00                   u32 LE body_len = 0
```

Call + response (headers only; bodies opaque):

```
→ {"type":"call","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"module":"stub","deadline_ms":300000}
   body: {"name":"stub_echo","arguments":{"text":"hi"}}
← {"type":"call_frame","effect":{"incarnation":"1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42","seq":1},"k":"response","binary":false,"last":true}
   body: (module response bytes, verbatim)
```

Refusal:

```
← {"type":"call_frame","effect":{…,"seq":2},"k":"error","binary":false,"last":true}
   body: {"code":"fed_not_exposed","message":"tool 'stub_hidden' on module 'stub' is not exposed to peer ae216c2e…"}
```
