# rdv-wire — the CortexKit rendezvous & relay protocol (v1 draft)

**Status:** r1 — DRAFT (for Oracle pass, then broker gate)
**Owner:** FED (subc-federation). **Normative parents:**
`subconscious/docs/subc-federation-phase3-design.md` v2.1 (locked
decisions), `docs/phase-3-plan.md` r2, `docs/fed-wire.md` r4.1 (the peer
protocol this discovers endpoints for).
**Scope:** everything between a fed-module and the CortexKit cloud:
device enrollment, the control WebSocket (registry + signaling), and the
relay pipe. The device↔device protocol stays fed-wire; rdv-wire never
carries fed-frames except as opaque relay ciphertext.

Conventions: MUST/SHOULD/MAY per RFC 2119. "DO" = the AccountDO unless
qualified. "Device static" = the X25519 Noise static keypair (fed-wire
§4). All JSON on this protocol follows the strict-JSON discipline
(§1.2). All security-relevant timestamps are **server wall-clock,
milliseconds since epoch**; devices never make TTL or trust decisions on
local wall-clock (design [#16]).

Versioning: this document versions independently of fed-wire. The
control-WS subprotocol string is `rdv-v1`; breaking changes bump it.
HTTP endpoints are versioned by path (`/v1/…`).

---

## 1. Invariants

- **R1 — discovery is not trust.** Nothing delivered over rdv-wire ever
  makes a peer routable. Verification state is local-authored only
  (design [C#8]): registry entries, offers, and candidates materialize
  as `verified:false`, and a fed-module MUST ignore any
  `verified:true` arriving from any cloud path.
- **R2 — the cloud holds no key material that matters.** The cloud
  never sees a device private key (X25519 or Ed25519), a Noise session
  key, or a fed-frame plaintext. Compromise of every Worker and DO
  yields metadata, DoS, and rogue-offer capability — never decryption
  or routability.
- **R3 — one device, one identity.** The X25519 static and its Ed25519
  companion are enrolled, stored, and revoked as ONE device record. No
  cloud or device code path may treat "signed by the enrolled Ed25519
  key" as sufficient evidence of device identity without the record's
  X25519 static being the identity in play (broker pin).
- **R4 — proof-of-possession everywhere.** Every authenticated surface
  (enroll, control-WS hello, relay upgrade) requires a fresh
  server-issued challenge answered with device key material. Tokens
  name a device; they never authenticate one. A stolen token file is
  inert (design [C-Q1]).
- **R5 — server-authoritative state, signed on the way out.** Account
  state (registry, tombstones, offers) is asserted only by the DO, and
  every DO→device message that asserts it is signed by the account
  signing key (§5). Devices verify before acting; an unsigned or
  badly-signed assertion is dropped and counted, never acted on.
- **R6 — identity from the proven session, never the message.**
  Post-hello, the DO attributes every WS message to the device proven
  at hello. A message field claiming a different device is a protocol
  violation (close `4008`).
- **R7 — fail-closed deployment.** A production rendezvous build
  contains no FakeVerifier and no bypass. Dev deployments gate
  enrollment on a pre-shared operator secret checked before any DO
  write, by construction, not configuration (broker pin).

### 1.2 Strict JSON + canonical form

All rdv-wire JSON (HTTP bodies, WS text messages, signed payloads):

- UTF-8, no BOM. Duplicate keys anywhere → reject the whole message.
- Unknown top-level fields → reject for device→server messages
  (anti-smuggling); server→device messages tolerate unknown fields
  (forward compatibility) EXCEPT inside the signature envelope's signed
  payload, which is verified byte-exact.
- **Canonical form** (for signing only): object keys sorted
  byte-lexicographically at every depth, no insignificant whitespace,
  numbers as shortest round-trip decimal without exponent, strings
  NFC-normalized as sent (no re-normalization — the signer's bytes are
  the canon). Signatures are computed over the canonical serialization;
  verifiers MUST re-canonicalize the received payload object and
  compare/verify against exactly those bytes.

## 2. Identity material

### 2.1 Companion signing key

The device key file (fed-wire §4) gains an optional Ed25519 keypair:

```jsonc
{
  "x25519_private_hex": "…",           // existing, unchanged
  "ed25519_private_hex": "…"           // NEW, optional
}
```

- Fingerprint, verify-code, Noise, and all fed-wire behavior key on the
  X25519 static exactly as before. The Ed25519 key exists ONLY for
  rdv-wire signatures (enrollment, hello, relay-upgrade PoP).
- Loaders MUST accept files without the Ed25519 field (phase-2 files).
  `fed-cli key upgrade <path>` generates and appends the Ed25519 key
  in-place (atomic rewrite), leaving the X25519 identity untouched.
  Enrollment and control-WS auth REQUIRE the companion key and MUST
  fail with a distinct error naming the upgrade command on legacy
  files; nothing else may.

### 2.2 Account signing key

Minted per account inside the AccountDO at first enrollment: Ed25519.
The public half plus a `key_id` (8-byte random hex, stable for the key's
lifetime) is delivered to every device in the enrollment response and
`registry_snapshot`; devices pin `(account_id → key_id, pubkey)` at
enrollment time and update the pin only through a signed
`registry_snapshot` delivered over a PoP-authenticated hello.

**v1 lifecycle (locked):** the key is non-rotatable. Envelope carries
`key_id` from day 1 so rotation can ship later without a wire break.
Compromise/loss recovery in v1 is **account reset**: all devices
tombstoned, registry cleared, every device re-enrolls and re-runs the
pairing ceremony. Documented as the §12 runbook procedure; seamless
rotation (old key signs new key) is explicitly deferred.

## 3. Enrollment

### 3.1 Flow

```
POST /v1/device/enroll/challenge   (JWT)            → challenge
POST /v1/device/enroll             (JWT + proofs)   → device record + token
```

1. `challenge` request: `{account_jwt}` (header), body
   `{x25519_pubkey_hex, ed25519_pubkey_hex, device_name, platform}`.
   The Worker verifies the JWT via the AccountVerifier (CKCRED JWKS in
   production; §1 R7 governs dev), resolves `account_id`, and forwards
   to that account's DO. The DO responds:

```jsonc
{
  "challenge_id": "<ULID>",
  "nonce": "<32B hex>",                  // random
  "server_eph_x25519_pubkey": "<32B hex>",
  "expires_at_ms": 0                     // now + 60s, server clock
}
```

2. `enroll` request carries the **dual PoP** (broker-pinned
   construction):

```jsonc
{
  "challenge_id": "…",
  "enrollment": {                        // the SIGNED payload, canonical form
    "account_id": "…",
    "x25519_pubkey_hex": "…",
    "ed25519_pubkey_hex": "…",
    "device_name": "…",
    "platform": "…",
    "nonce": "<the challenge nonce>"
  },
  "ed25519_sig_hex": "…",               // Ed25519 over canonical(enrollment)
  "x25519_proof_hex": "…"               // see below
}
```

```
x25519_proof = HMAC-SHA256(
    key = SHA-256( X25519-DH(device_static_priv, server_eph_pub) ),
    msg = nonce ‖ server_eph_x25519_pubkey )
```

The raw DH output is hashed before use as the MAC key, and the MAC
covers the server ephemeral as well as the nonce, binding the proof to
this exact challenge exchange (broker pins). The DO verifies BOTH
proofs against the challenge row and rejects if either fails, the
challenge is expired/consumed, or the pubkeys differ from the
challenge request. Challenges are single-use: consumed atomically on
first enroll attempt, success or failure.

### 3.2 Uniqueness, rotation, tombstone re-enrollment

- `(account_id, x25519_pubkey)` is unique — atomic upsert-or-reject
  inside the DO (design [C#6]). Concurrent enrolls of one pubkey: one
  wins, the loser gets `enroll_conflict`.
- Re-enrolling a live pubkey requires a **rotation proof**: the OLD
  Ed25519 key signs the new enrollment payload (field
  `rotation_sig_hex`); absent/invalid → `enroll_conflict`.
- Re-enrolling a **tombstoned** pubkey is allowed and lands as
  first-contact (design [C#7]): the DO clears nothing — the tombstone
  history is retained — and the new record carries
  `"reenrolled_after_tombstone": true`, which clients MUST surface in
  pairing UX ("previously removed device re-enrolling") and MUST NOT
  quiet-re-trust even though the verify-code matches.

### 3.3 Enrollment response

```jsonc
{
  "device_token": "<opaque base64url>",
  "token_expires_at_ms": 0,             // ≤ 90 days out
  "account_signing_key": {"key_id": "…", "ed25519_pubkey_hex": "…"},
  "registry_snapshot": { … §5.2 … }     // signed
}
```

`device_token` is opaque to devices. Server-side it names
`{account_id, x25519_pubkey, token_id, token_version, expires_at_ms}`
(HMAC-sealed by a relay/DO shared secret or stored server-side — an
implementation choice; the WIRE contract is only opacity + the named
fields' semantics). Custody: written 0600 at the profile's
`device_token_path`.

### 3.4 Revoke / rotate effects

On device removal (`fed-cli devices remove`, CK app later) or token
rotation the DO atomically: bumps `token_version`, invalidates the old
token, persists the signed tombstone (removal only, §5.4), closes that
device's live control-WS (`4001 revoked`), invalidates unconsumed relay
grants, and instructs the RelayDO to close live pipes bound to the
device (§7.4: pipes MUST close within one heartbeat interval). There is
no two-valid-token window (design [#10]).

## 4. Control WebSocket

- `GET /v1/ws` with subprotocol `rdv-v1`, `Authorization: Bearer
  <device_token>`. The Worker validates the token shape and routes to
  the DO; the DO immediately sends a `hello_challenge` (nonce +
  server ephemeral, same shape as §3.1) and the device answers with the
  dual PoP (Ed25519 sig over `{nonce, x25519_pubkey_hex}` canonical +
  the X25519 proof). Wrong/expired proof → close `4003 auth_failed`
  without further output. Token version stale → `4001 revoked`.
- After hello the DO sends `registry_snapshot` plus the backlog:
  undelivered signed tombstones and join events (retained ≥ 30 days).
- One control-WS per device: a second successful hello for the same
  device closes the first (`4002 superseded`) — last-in wins (a device
  reconnecting through a NAT rebind must not be locked out by its own
  ghost).
- **Seq discipline:** every device→DO message carries `seq` (u64,
  monotonic per WS session, starting 1). `seq ≤ last_seen` → close
  `4008 protocol_violation`. DO→device messages carry `server_seq`
  (monotonic per account) so devices can detect gaps and re-snapshot.
- Heartbeat: WS ping/pong per the platform; the DO may hibernate
  (Cloudflare WS hibernation API) — signaling budgets (§6.4) absorb
  cold wake.

## 5. Signed account state

### 5.1 Signature envelope

Every DO→device message asserting account state is wrapped:

```jsonc
{
  "type": "signed",
  "key_id": "…",
  "payload": { "type": "registry_delta", … },   // canonical form when signed
  "sig_hex": "…"                                 // Ed25519(account key, canonical(payload))
}
```

Devices MUST verify `key_id` matches the pinned account key, then
verify the signature over the re-canonicalized payload. Failure →
drop, increment a local counter, never act. Message types requiring
the envelope: `registry_snapshot`, `registry_delta`, `tombstone`,
`connect_offer`, `device_joined`. Types that don't (server-local,
carry no account-state assertion): `hello_challenge`, `connect_accept`
relay (the accept's CANDIDATES are asserted by the offer/accept
snapshot-hash rule §6.3), `relay_grant`, rate-limit refusals, pongs.

### 5.2 Registry

Entry per design §5.2 (pubkey, name, platform, candidates with
kind/addr/generation/observed_at_ms/expires_at_ms, last_seen_ms,
online), plus `ed25519_pubkey_hex` and
`reenrolled_after_tombstone`. Rules:

- The `public` candidate is server-stamped from the control-WS's
  observed source IP + the device's advertised listen port; a
  device-supplied `public` is overwritten unconditionally (design #9).
- A device's writes touch only its OWN row (R6). Candidate updates are
  coalesced server-side: at most one `registry_delta` per device per
  10 s window (later updates within the window supersede in place and
  flush at window end) — a flapping device cannot churn peers faster
  (design [#15]).
- `generation` (u64) increments per accepted candidate-set write;
  deltas carry the full new candidate set (no incremental candidate
  diffs — sets are ≤ 3 entries).
- Device cap: 50 per account (`enroll_limit` refusal). Registry reads
  come only as signed snapshot/deltas over the WS — there is no
  unauthenticated read surface.

### 5.3 `registry_delta` / `device_joined`

Delta: `{device (full row), change: "added"|"removed"|"updated"|
"online"|"offline"}`. Removal deltas accompany (never replace) the
tombstone. `device_joined` is emitted on every new enrollment,
retained in the ≥30-day backlog, and MUST be surfaced by clients as an
un-dismissible notice until acknowledged (fed-cli `devices` banner +
`devices ack <fp>` — design [#17]).

### 5.4 Tombstones

`{type:"tombstone", x25519_pubkey_hex, enrollment_id, generation,
issued_at_ms}` — signed, persisted by the DO indefinitely, delivered
in every backlog until each device acks (`tombstone_ack {generation}`).
Device obligations on receipt (design [C#7], enforcement is fed-module
slice D): persist locally (survives restart, outlives registry state),
close live Noise sessions to that pubkey, refuse future handshakes,
honor over any static profile `addr`, invalidate outstanding relay
grants toward it. Local tombstone persistence is append-only and keyed
by pubkey + generation.

## 6. Signaling

### 6.1 `connect_request` → `connect_offer`

Device A (initiator per §6.5) sends
`{type:"connect_request", seq, to:"<pubkey hex>", offer_nonce:"<16B hex>"}`.
The DO validates rate limits (token bucket: 10/min per source device,
30/min per target device), target exists + not tombstoned, then emits
to B a **signed** offer:

```jsonc
{
  "type": "connect_offer",
  "from": "<A pubkey>",
  "candidates": [ …A's current candidate set… ],
  "offer_nonce": "…",
  "snapshot_hash": "<SHA-256 of canonical(A's registry row)>",
  "issued_at_ms": 0,
  "expires_at_ms": 0                    // issued + 30s
}
```

The DO stamps candidates and snapshot_hash from ITS current row for A —
the offer never carries device-authored candidates (R5).

### 6.2 Offer handling at the target

- Expired offer (`expires_at_ms` past, server clock reference is the
  message itself) → drop.
- From an unverified pubkey outside the local pairing window
  (design §5.6) → drop quietly, count locally.
- Otherwise answer: `{type:"connect_accept", seq, to:"<A>",
  offer_nonce, candidates:[…]}`.

### 6.3 Accept validation (anti-poisoning, design [#15])

The DO validates the accept: `offer_nonce` matches a live offer it
issued (single-use, consumed), and `candidates` ⊆ B's CURRENT registry
row's candidate set (byte-equal entries, compared against the row at
accept time). Violations → typed refusal to B, nothing to A. Valid →
relayed to A wrapped `{type:"connect_accepted", from:"<B>",
candidates, offer_nonce}` (unsigned; integrity comes from the DO
having validated subset-of-signed-state, and A dials Noise-pinned
candidates — a wrong address can only fail the handshake, R1/R2).

### 6.4 Budgets

Signaling has its own deadline budget ≥ 5 s decoupled from dialing;
the per-candidate dial timer (~2 s) starts only on `connect_accepted`
(design [#13]). Cold-wake p99 is measured in slice B and the budget
re-tuned from data; the number lands in this section at slice-B merge.

### 6.5 Initiator rule (restated from design §5.4, normative here)

For any two devices that can see each other via one account —
verified or not — the lexicographically lower X25519 pubkey is the
sole `connect_request` initiator. The §5.6 pairing window gates
willingness to ANSWER unverified offers, never initiator selection.
Dial order on accept: lan → public → relay, with the candidate-hygiene
rules of design §5.4 (fed-module slice C/D owns enforcement).

### 6.6 `relay_open` → `relay_grant`

`{type:"relay_open", seq, to:"<pubkey>", nonce:"<16B hex>"}` →
rate-limited like connect_request. The DO mints a pipe and TWO grants,
delivering one to each side:

```jsonc
{
  "type": "relay_grant",
  "pipe_id": "<ULID>",
  "relay_url": "wss://…/v1/pipe/<pipe_id>",
  "pipe_token": "<opaque>",
  "side": "a" | "b",
  "peer": "<other pubkey>",
  "issued_at_ms": 0,
  "expires_at_ms": 0                    // issued + 60s (redemption TTL)
}
```

A replayed `relay_open` (same nonce within retention) mints nothing and
returns `duplicate_rejected`. Grants are single-redemption (§7.2).

## 7. Relay

### 7.1 Pipe token

```
pipe_token = base64url( pipe_id ‖ side ‖ device_pubkey ‖ token_version ‖ exp_ms ‖ nonce ‖
                        HMAC-SHA256(relay_key, all-preceding-bytes) )
```

`relay_key` is shared between AccountDO and RelayDO (Worker secret).
The token binds device, side, pipe, token_version, and expiry; the
RelayDO can validate it stateless-first, then enforce single-use.

### 7.2 Upgrade and redemption

`GET /v1/pipe/<pipe_id>` WS upgrade with the token + a PoP exchange
(the RelayDO issues its challenge in the first WS message post-upgrade;
the device answers with the dual PoP; failure → close `4003`, slot NOT
consumed until PoP passes — a thief who can't answer PoP cannot burn
the legitimate side's slot). Then:

- Atomic check-and-consume per side inside the DO (single-threaded —
  no TOCTOU, design [C#1]). Second redemption of a consumed side →
  close `4004 consumed`.
- Wrong device for the side / wrong side / expired / bad HMAC → `4003`.
- Both sides redeemed → the pipe is live: verbatim binary bridging,
  16 MiB max message (oversize → `4009 frame_too_large`, pipe closes
  both ways), WS backpressure propagated end-to-end (a slow reader
  throttles the writer; no unbounded buffering).

### 7.3 Pipe lifecycle

- **Idle teardown:** no binary message in `relay_idle_timeout`
  (≥ max(10× the pair's keepalive cadence, 5 min); the DO learns the
  cadence from grant metadata) → close BOTH ends `4000 idle`. The
  fed-module treats `4000` as **dormant, not partition** (design
  [C#3]; fed-module slice F2 owns the state machine).
- Any other close (peer gone `4005 peer_closed`, revoked `4001`,
  violation `4008`, cap `4009`) → surfaced distinctly; `4005` follows
  fed-wire partition classification.
- After ANY teardown the pipe_id is retired: future redemptions →
  `4004`. Reconnect = fresh `relay_open` → new pipe_id + grants.
- **Ongoing revalidation:** at every heartbeat interval the RelayDO
  re-checks both sides' token_version against the account state; stale
  → close `4001` within one interval (design [#10]).

### 7.4 Metering (recorded from v1, enforcement out of gate)

Per pipe the RelayDO records `{account_id, pipe_id, devices, opened_ms,
closed_ms, warm_ms, bytes_a_to_b, bytes_b_to_a, close_code}` to its
SQLite. Aggregation/billing is explicitly outside the phase gate; the
counters exist so later billing needs no wire or DO change.

## 8. Rate limits and refusals

Typed refusal shape (unsigned): `{type:"refusal", of_type, of_seq,
code, message, retry_after_ms?}`. Codes: `rate_limited`,
`target_unknown`, `target_tombstoned`, `target_offline` (relay_open
only; connect_request to an offline target queues the offer in backlog
instead), `duplicate_rejected`, `enroll_conflict`, `enroll_limit`,
`bad_request`, `internal`. Refusals never carry account state (R5
exemption). Token buckets are per-device server-side; devices SHOULD
apply client-side pacing but the server is authoritative.

## 9. Close codes (control + relay WS)

| code | meaning |
|---|---|
| 4000 | idle teardown (relay; dormant, not partition) |
| 4001 | token revoked / version stale |
| 4002 | superseded by a newer session (control) |
| 4003 | auth/PoP failure |
| 4004 | grant side already consumed / pipe retired |
| 4005 | peer side closed (relay) |
| 4008 | protocol violation (seq replay, identity mismatch, schema) |
| 4009 | frame cap exceeded |

## 10. fed-wire r5 companion changes (land with fed-module slice F1)

1. `hello` gains optional `connection_attempt_id` (16B hex, minted per
   dial attempt). When both sides of a completed handshake present
   attempt-ids and a session to the same peer static is already live,
   the JOINER (the side whose session is newer by its own bookkeeping)
   closes the new session with `bye {code:"fed_duplicate_session"}`
   BEFORE any re-HELLO/re-export effects — extending fed-wire §2.1's
   simultaneous-dial rule to multi-carrier without wall-clock or
   thrash. Absent attempt-ids → r4 behavior (the field is additive).
2. New outer-carrier section: fed records over WS binary messages,
   framing invariant normative — exactly one fed record per WS message,
   `ws_message_len == 4 + length_prefix_value`, any mismatch (zero
   records, concatenation, prefix disagreement, cross-message split) →
   typed framing-error close. The length prefix is retained as a
   consistency check, not a length source.
3. §12 close vocabulary: note that carrier-level close classification
   (dormant vs partition) is defined by rdv-wire §7.3 when the carrier
   is a relay pipe.

## 11. Threat model (per surface)

| Surface | Attacker capability | Blocked by |
|---|---|---|
| enroll | stolen JWT, no device keys | dual PoP (§3.1) — cannot prove either key |
| enroll | stolen JWT + attacker's own keys | enrolls a VISIBLE rogue device (signed `device_joined`, un-dismissible banner); ceremony still gates routability (R1) |
| enroll race | concurrent double-enroll | DO-atomic upsert (§3.2) |
| token file theft | replay token | PoP at every use (R4) — inert without private keys |
| control WS | seq replay, identity spoofing | §4 seq discipline, R6, close 4008 |
| registry | candidate poisoning (own row only) | server-stamped public, coalescing, R5 signing |
| offers | fake/stale/replayed offers | signed offers, nonce single-use, expiry, accept-subset validation (§6.3) |
| offers | spam to unverified targets | pairing window + rate limits (§6.2) |
| relay | token theft/replay | per-side single-use + PoP-before-consume (§7.2) |
| relay | revoked device keeps pipe | heartbeat revalidation (§7.3) |
| relay | plaintext exposure | never present (R2) — Noise ciphertext only |
| cloud compromise | full metadata, DoS, rogue offers, wrong addresses | R1/R2: no routability, no plaintext, ceremony hard-locked |
| dev deployment | open enrollment | R7 fail-closed operator secret + compile-excluded FakeVerifier |

## 12. Account reset (v1 signing-key compromise procedure)

Operator-initiated (support tooling later; v1 = a documented DO admin
endpoint behind Cloudflare Access): tombstone every device, clear the
registry, mint a fresh account signing key + key_id. Every device's
next hello receives the tombstone backlog (including its own) and a
`key_id` it does not pin → devices MUST treat an unknown key_id as
"account reset", surface it loudly, and require re-enrollment +
re-pairing. Nothing auto-re-trusts.

## 13. Conformance checklist (v1)

Enrollment: dual-PoP forgery (each half alone) rejected; challenge
single-use; expired challenge rejected; pubkey-mismatch-vs-challenge
rejected; double-enroll race → one winner; rotation without old-key
sig rejected; tombstoned re-enroll flagged first-contact.
Control WS: hello PoP forgery rejected; token-version staleness closes
4001; seq replay closes 4008; superseded session closes 4002; backlog
delivered post-offline (tombstone + join events ≥ 30 days).
Signing: every signed type verifies against the pinned key; bad sig /
wrong key_id dropped-not-acted; non-canonical payload (reordered keys,
duplicate keys, extra fields inside payload) rejected by BOTH the TS
and Rust verifiers (cross-language conformance loop).
Registry: device-supplied public candidate overwritten; foreign-row
write rejected 4008; coalescing window enforced; generation
monotonic.
Signaling: offer expiry honored; accept-candidates-subset enforced;
offer_nonce single-use; rate limits typed; initiator rule (lower
pubkey) table-tested including the pairing-window-doesn't-flip case.
Relay: wrong-device/side/expired/replayed token rejected; PoP before
slot consumption; both-sides-redeemed bridging verbatim (byte-exact
vector); 16 MiB cap closes 4009; backpressure propagates (slow-reader
test); idle close is 4000 and pipe_id retired; revoked device's pipe
closes within one heartbeat; metering row written on every close.
fed-wire r5: attempt-id double-win → exactly one session survives,
zero GOODBYEs on survivor; WS framing negative vectors (empty message,
concatenation, prefix mismatch, cross-message split) each close with
the typed framing error.
