# rdv-wire — the CortexKit rendezvous & relay protocol (v1 draft)

**Status:** r4 adds the account-signed hub descriptor that ck-bus reads (§6.4.2).
Earlier status, kept for history: GATED amendment batch at r5 (round 4, oracle
bg_3129e794: generation/rollover/bounding/receipt/plan folds all PASS;
one clustered MAJOR folded here — evidence rows store the FULL original
device_joined payload (identity-only fields could not recreate the
original notice), rematerialized notices are NOTICE EVIDENCE ONLY (never
overwrite registry truth: no revoked-device resurrection, no clobbering
a re-enrolled row), stale join→resync/snapshot recovery wording removed
from the ladder + rollover + vectors (the sidecar exists precisely
because snapshots cannot carry those notices). Demotion-converts-not-
creates bound argument verified. Rollout: A-C5 and A-C8 SERVER-FIRST.
The batch is LOCKED; phase-3b C2/C5/C8/B6 implement against it.)
**Owner:** FED (subc-federation). **Normative parents:**
`subconscious/docs/subc-federation-phase3-design.md` v2.1 (locked
decisions), `.cortexkit/internal-docs/designs/phase-3-plan.md` r2, `docs/fed-wire.md` r4.1 (the peer
protocol this discovers endpoints for).
**Scope:** everything between a fed-module and the CortexKit cloud:
device enrollment, the control WebSocket (registry + signaling), and the
relay pipe. The device↔device protocol stays fed-wire; rdv-wire never
carries fed-frames except as opaque relay ciphertext.

Conventions: MUST/SHOULD/MAY per RFC 2119. "DO" = the AccountDO unless
qualified. "Device static" = the X25519 Noise static keypair (fed-wire
§4). All security-relevant timestamps are **server wall-clock,
milliseconds since epoch**; devices never make TTL or trust decisions on
local wall-clock (design [#16]).

Versioning: this document versions independently of fed-wire. The
control-WS subprotocol string is `rdv-v1`; breaking changes bump it.
**Negotiation:** the WS upgrade MUST select exactly one subprotocol the
client offered; if the server supports none of them, it rejects the
upgrade with HTTP 426 + a JSON body naming its supported versions — it
never accepts the socket and speaks a different version. HTTP endpoints
are versioned by path (`/v1/…`) and remain stable while supported.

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
- **R4 — proof-of-possession everywhere, transcript-bound.** Every
  authenticated surface (enroll, control-WS hello, relay upgrade)
  requires a fresh server-issued challenge answered with device key
  material over a **purpose-tagged context** (§2.3) that binds the
  account, the challenge, and the surface. Tokens name a device; they
   never authenticate one. A stolen token file is inert (design [C-Q1]).
   The narrow HTTP enrollment-status exception in §3.6 accepts only an
   enrollment bearer for a read; collect, refresh and withdrawal still require
   the target-key possession signature defined in §3.6.
- **R5 — server-authoritative state, signed on the way out.** Account
  state (registry, tombstones, offers, accepts) is asserted only by the
  DO, and every DO→device message that asserts it is signed by the
  account signing key (§5). Devices verify before acting; an unsigned
  or badly-signed assertion is dropped and counted, never acted on.
- **R6 — identity from the proven session, never the message; authority
  per message type.** Post-hello, the DO attributes every WS message to
  the device proven at hello, and validates the sender's AUTHORITY for
  each message per the §8.2 table. A message field claiming a different
  sender, or a message the sender lacks authority for, is a protocol
  violation (close `4008`).
- **R7 — fail-closed deployment.** A production rendezvous build
  contains no FakeVerifier and no bypass. Dev deployments gate
  enrollment on a pre-shared operator secret checked before any DO
  write, by construction, not configuration (broker pin).

### 1.2 Strict JSON + canonical form

All rdv-wire JSON (HTTP bodies, WS text messages, signed payloads):

- UTF-8, no BOM. Duplicate keys anywhere → reject the whole message.
- Only the four ASCII JSON whitespace characters (space U+0020, tab U+0009,
  line feed U+000A, and carriage return U+000D) are insignificant between tokens.
  Any other character used as whitespace outside a string, including U+00A0,
  U+2028 and U+FEFF (also as a leading byte-order mark), is a parse error.
- `__proto__` is an ordinary object key, preserved and sorted like every other
  key in the canonical form, never interpreted as an object's prototype.
- Unknown top-level fields → reject for device→server messages
  (anti-smuggling: the server is the receiver, and a device is not
  trusted). server→device messages tolerate unknown fields (forward
  compatibility), and so does a signed payload: the signature is
  verified over the canonical re-serialization of the RAW payload
  (§5.1), so an unknown field is already authenticated by the DO's key,
  and a receiver then ignores it. A device cannot be fed a field
  without that key, so refusing one would protect only against the
  signer, which is already trusted, while locking out every deployed
  client whenever the worker adds a field.
- **Two signed shapes refuse unknown fields: `<row>` (a registry row,
  wherever it appears) and `tombstone`.** These carry the lineage and
  revocation state that decides admission (§13a "Lineage fields travel
  together", and `.cortexkit/internal-docs/designs/t1-tombstone-supersession.md` §9), so a change to them
  must never be silently ignored by an older client. Changes to admission or
  revocation go through an explicit capability gate and a worker-first rollout.
  The `capabilities` routing-hint
  member (§5.2) requires readers to deploy before the worker emits it because
  older row readers refuse the new field. It does not relax either shape's
  unknown-field refusal or change admission semantics.
- **Producer rule for every other signed payload type:** a field added
  to an existing type MUST be one an older client can safely ignore, so
  its absence means exactly what an older client does. Anything that
  changes admission, trust or revocation arrives as a new payload type,
  a new version, or a field of one of the two strict shapes above, never
  as an optional field an older client would drop.
- **Canonical form** (for signing/MAC only), chosen for byte-identical
  implementability in both JS and Rust:
  - Object keys sorted byte-lexicographically at every depth; no
    insignificant whitespace.
  - **No floating-point numbers anywhere in signed payloads.** Every
    numeric quantity (timestamps, seq, generation, expiry, counters)
    is a **decimal string** (`"1783419580000"`), avoiding IEEE-754 vs
    arbitrary-precision divergence entirely. JSON number literals in a
    signed payload → reject.
  - Strings MUST be valid UTF-8 in NFC; a signer MUST NOT emit non-NFC
    strings and a verifier MUST reject payloads containing non-NFC
    strings (both sides use an NFC check, not normalization — bytes on
    the wire are the canon and non-NFC is invalid rather than
    re-normalized).
  - String escaping: only the two mandatory escapes `\"` and `\\` plus
    `\u00XX` for control characters U+0000–U+001F (lowercase hex);
    every other character is emitted literally. A payload using any
    other escape (including `\/`, `\uXXXX` for printable characters,
    or uppercase hex) → reject.
  - `true`/`false`/`null` literal; arrays preserve order.
- Golden canonicalization vectors (valid + reject cases including
  reordered keys, duplicate keys, number literals, non-NFC, gratuitous
  escapes) are committed once and consumed by BOTH the TS and Rust
  test suites (the cross-language conformance loop).

## 2. Identity material

### 2.1 Companion signing key

The device key file (fed-wire §4, §13) gains an optional Ed25519 keypair:

```jsonc
{
  "private_key_hex": "…",              // existing X25519 private key, unchanged
  "public_key_hex": "…",               // existing X25519 public key, unchanged
  "ed25519_private_hex": "…"           // NEW, optional: the 32-byte Ed25519 seed
}
```

All three values are lowercase hex of 32 bytes. The Ed25519 public key is
derived from the seed and is not stored.

- Fingerprint, verify-code, Noise, and all fed-wire behavior key on the
  X25519 static exactly as before. The Ed25519 key exists ONLY for
  rdv-wire signatures (enrollment, hello, relay-upgrade PoP).
- Loaders MUST accept files without the Ed25519 field (phase-2 files).
  `ck callosum key upgrade <path>` generates and appends the Ed25519 key
  in-place (atomic rewrite), leaving the X25519 identity untouched.
  Enrollment and control-WS auth REQUIRE the companion key and MUST
  fail with a distinct error naming the upgrade command on legacy
  files; nothing else may.

### 2.2 Account signing key

Minted per account inside the AccountDO at first enrollment: Ed25519.
The public half plus a `key_id` (8-byte random hex, stable for the key's
lifetime) is delivered to every device in the enrollment response and
`registry_snapshot`; devices pin `(account_id → key_id, pubkey)` at
enrollment time.

**v1 lifecycle (locked):** the key is non-rotatable. The envelope
carries `key_id` from day 1 so rotation can ship later without a wire
break. **Unknown-key_id handling (v1, fail-locked — Oracle 12):** a
device receiving a signed message whose `key_id` differs from its pin
enters `account_key_mismatch` lockout: it drops the message, stops
acting on ALL cloud-delivered state for that account (existing local
peers, candidates, and verification state keep working — R1 cuts both
ways), surfaces the condition loudly, and exits lockout only through a
fresh interactive login plus an explicit local `ck callosum account reset
--confirm`. The cloud can therefore force a device OFFLINE from
discovery (it always could — DoS is in its power) but can never use a
key swap to steer a device into silently re-pairing against substituted
records. [UPSTREAM: a CKCRED-signed reset certificate (old account
authority signs the new key) would upgrade this to authenticated
rotation; escalated to broker as a CKCRED-scoped decision — v1 ships
the lockout.]

### 2.3 PoP contexts (transcript binding)

Every PoP surface signs and MACs a **purpose-tagged canonical context**
— never bare nonces (Oracle 1, 2). The two proofs of a dual PoP cover
the SAME context bytes:

```
context_hash = SHA-256( canonical(context) )
ed25519_sig  = Ed25519-sign( device_ed25519_priv, context_hash )
x25519_proof = HMAC-SHA256(
    key = SHA-256( "rdv-v1 pop" ‖ X25519-DH(device_static_priv, server_eph_pub) ),
    msg = context_hash )
```

Contexts per surface (strings except the `capabilities` array; all fields
required unless marked optional):

- `enroll` — `{domain:"rdv-v1/enroll", account_id, challenge_id, nonce,
  server_eph_x25519_pubkey, x25519_pubkey_hex, ed25519_pubkey_hex,
  device_name, platform}`, plus `push_seal_pubkey_hex` **when and only when the
  device supplied one on the challenge**, and `capabilities` **when and only
  when the device supplied that member on the challenge**. `capabilities` is
  a member of this same context object, not a nested metadata object or a
  suffix outside the hash. Its value is the exact validated array (§5.2);
  canonical key sorting places it immediately after `account_id` and before
  `challenge_id`. An explicit `[]` is included in both proofs. When absent,
  the member is omitted entirely, not defaulted into the context, so the
  transcript is byte-identical to enrollment without this extension.
  Canonicalization is over PRESENT keys sorted by UTF-8 byte order and the key
  names are inside the hashed bytes, so optional members need no fixed position
  and a name mismatch fails at the first enrollment rather than at first use.
  Two rules that are not derivable from the field list:
  1. **The server builds this context from the STORED CHALLENGE, never from the
     completion request.** A client that sends the field to a server not yet
     storing it therefore produces a different context and is refused, which is
     what makes accept-before-bind structural rather than procedural.
  2. **The client MUST bind the value IT SENT, never a value echoed back by the
     server** — and the challenge response deliberately does not echo it. If the
     client bound an echo, a server that substituted a key would have both sides
     binding the substituted value: the proof verifies, and the binding
     authenticates the server's copy rather than the device's own, which is the
     substitution this context exists to prevent.
- `hello` — `{domain:"rdv-v1/hello", account_id, token_id,
  token_version, challenge_id, nonce, server_eph_x25519_pubkey,
  x25519_pubkey_hex}`
- `relay` — `{domain:"rdv-v1/relay", account_id, pipe_id, side,
  pipe_token_hash (SHA-256 hex of the full token bytes), challenge_id,
  nonce, server_eph_x25519_pubkey, x25519_pubkey_hex}`

A proof minted for one surface, account, challenge, or pipe cannot be
spliced into another: the domain tag, account_id, and challenge_id are
inside both proofs. The DO reconstructs the expected context from its
own challenge row and the proven token/pipe state — never from
device-supplied context fields.

### 2.4 Challenge lifecycle (all surfaces — Oracle 5)

Challenges are rows keyed `(purpose, account_id, challenge_id)` with
`{nonce, server_eph_priv, expires_at_ms, consumed}`:

- TTL: 60 s (enroll), 30 s (hello, relay). Expired → reject.
- **Consumed atomically on the first proof attempt, success or
  failure.** A second attempt against the same challenge → reject.
- Challenge rows live in DO storage; a row missing after DO
  restart/hibernation fails closed (the device re-requests a
  challenge). `server_eph_priv` is deleted with the row.

## 3. Enrollment

### 3.1 Flow

```
POST /v1/device/enroll/challenge   (JWT)            → challenge
POST /v1/device/enroll             (JWT + proofs)   → device record + token
```

1. `challenge` request: `{account_jwt}` (header), body
   `{x25519_pubkey_hex, ed25519_pubkey_hex, device_name, platform}`.
   New enrollment writers also send `signin_context`, the opaque account-issued
   five-minute sign-in provenance assertion from successful login. Readers accept
   its absence for rollout; enforced new enrollment refuses absence or invalid
   provenance with `signin_context_required`. Clients never guess a sign-in method
   from a human JWT. Only the existing optional `push_seal_pubkey_hex` and
   `capabilities` may additionally appear.
   The client MAY also supply `capabilities`, with the format and limits of
   §5.2. The DO validates and stores the list and its presence with the
   challenge, alongside `device_name` and `platform`. The DO includes these
   stored values in the context signed and MACed by the §2.3 proofs.
   A malformed list is refused with HTTP 400. Absence leaves the legacy
   proof transcript unchanged and enrolls a row with no advertised capabilities.
   The Worker verifies the JWT via the AccountVerifier (CKCRED JWKS in
   production; §1 R7 governs dev), resolves `account_id`, and forwards
   to that account's DO, which stores a challenge row (§2.4) binding
   THESE pubkeys and metadata, and responds:

```jsonc
{
  "challenge_id": "<ULID>",
  "nonce": "<32B hex>",
  "server_eph_x25519_pubkey": "<32B hex>",
  "expires_at_ms": "…"
}
```

2. `enroll` request: `{challenge_id, ed25519_sig_hex,
   x25519_proof_hex}` — both proofs over the `enroll` context of §2.3.
   The DO reconstructs the context from its challenge row (the pubkeys
   and metadata bound at challenge time; a mismatch is impossible by
   construction — the row IS the authority), verifies BOTH proofs,
   and rejects if either fails or the row is expired/consumed/missing.

### 3.2 Uniqueness, rotation, tombstone re-enrollment

- `(account_id, x25519_pubkey)` is unique — atomic upsert-or-reject
  inside the DO (design [C#6]). Concurrent enrolls of one pubkey: one
  wins, the loser gets `enroll_conflict`.
- Re-enrolling a live pubkey requires a **rotation proof**: the OLD
  Ed25519 key signs the new enrollment's `context_hash` (field
  `rotation_sig_hex`); absent/invalid → `enroll_conflict`.
- Re-enrolling a **tombstoned** pubkey is allowed and lands as
  first-contact (design [C#7]): tombstone history is retained and the
  new record carries `"reenrolled_after_tombstone": true`, which
  clients MUST surface in pairing UX ("previously removed device
  re-enrolling") and MUST NOT quiet-re-trust even though the
  verify-code matches.

### 3.3 Enrollment response

```jsonc
{
  "status": "active",
  "enrollment_id": "<ULID>",
  "device_token": "<opaque base64url>",
  "token_expires_at_ms": "…",           // ≤ 90 days out
  "account_signing_key": {"key_id": "…", "ed25519_pubkey_hex": "…"},
  "registry_snapshot": { … §5.2, signed … }
}
```

This is a success union, not an always-present device token. The other HTTP 200
variant is exactly `{status:"pending",enrollment:EnrollmentView,
enrollment_token:"<opaque>",retry_after_s:60}` (§3.6). Readers continue to accept
the pre-enforcement active response without `status`/`enrollment_id`; they MUST
NOT interpret a pending response as an empty or missing device credential.
The signed HTTP snapshot is unchanged: its payload has **no `server_seq`** and
is not a control-socket cursor. Its envelope is
`{type:"signed",key_id,payload:{type:"registry_snapshot",devices:[RegistryRow]},sig_hex}`
without `alg`. RegistryRow remains closed and has no pending state.

**Device-token internals are server-owned**: server-side it names
`{account_id, x25519_pubkey, token_id, token_version, expires_at_ms}`
and how that is sealed or stored is an implementation choice. (Pipe
tokens are the opposite: §7.1 is normative wire contract.) Custody:
written 0600 at the profile's `device_token_path`. The renewal contract below
permits the client to decode the claims needed for its proof and schedule;
decoding a token is not verification or authorization.

#### Device-token renewal (client behaviour)

A device token expires 90 days after it was issued. Renewal extends that
expiry without a user login: the device proves it still holds the Ed25519
signing key it enrolled with (the companion of its X25519 identity), and the
service extends the expiry recorded for that device. Renewal keeps the token ID,
version and enrollment unchanged, so open sockets and relay pipes stay
authorized through it. The service owner's full contract, including its
concurrency rules, is cortexkit-cloud `docs/designs/device-credential-exchange.md`,
Part A. The client relies on these parts:

- `POST /v1/device/token/renew/challenge`, empty body, bearer device token
  (including an expired token), returns `challenge_id`, `nonce` and
  `expires_at_ms`. Challenges live 300 seconds and are single-use.
- `POST /v1/device/token/renew`, same bearer, sends `challenge_id` and
  `ed25519_sig_hex`. It signs exactly these UTF-8 bytes, with the fixed literal
  service name, not the configured control host:
  `cortexkit-device-renew|v1|rdv.cortexkit.io|<account_ulid>|<x25519_pubkey_hex>|<token_id>|<challenge_id>|<nonce>`.
  ULIDs, lowercase 64-character hex and the 43-character base64url nonce are
  validated before signing; transcript fields cannot contain `|`.
- The success reply carries `device_token` and **decimal-string**
  `token_expires_at_ms` (a JSON number is refused). The replacement must retain
  the token ID and account/device/version binding, have an expiry later than
  the current token's expiry (both are service times; neither is compared with
  the device clock), and its body expiry must equal the reply expiry. A
  mismatch keeps the file.

One single-flight task checks at startup and every six hours, renewing with
30 days or fewer remaining, including immediately on expiry. Local time is
only a scheduling hint; the service accepts or refuses the proof. Retryable
failures use exponential backoff (30 seconds to one hour); `Retry-After` seconds
take precedence, with `retry_after_s` as fallback. The client caps a server
delay at one hour, the service's own ceiling, so a larger value from a proxy
cannot freeze renewal or credential-expired recovery. `challenge_expired` and
`challenge_spent` (409, renew step) refetch immediately, at most three challenges
per attempt. `rate_limited` / `challenge_limit` (429) and
`account_check_unavailable` (503) honor the delay. `device_removed` (401),
`signature_invalid` (401, renew step), `account_not_active` (403), and challenge
bearer errors `auth_failed` / `revoked` (401) stop automatic renewal for that
credential and log the code once at ERROR. Unknown, network and malformed
failures back off without modifying the file. A lost success reply is recovered
by renewing again with the token still held: the service reissues the token.

Renewal re-reads the credential under the stable sidecar writer lock shared with
operator writes, replacing only `device_token` through the atomic credential
writer. Metadata updates use the same locked read-modify-write operation so a
stale session projection cannot restore the old token. Join receipts and
tombstones in current daemon sessions are persisted to the managed store;
legacy metadata in the credential remains unchanged by renewal. An operator
replacement during HTTP is never overwritten. Success logs only the new UTC
expiry and does not reconnect an open control socket; push-submit already reads
the file per request.

HTTP 401 `device_token_expired` on the control upgrade and control close
`4003 device_token_expired` enter credential-expired recovery: try renewal and
resume dialing on success. Only terminal refusal retains the hand-replacement
wait; retryable failures keep retrying. Other 4003 reasons and `4001 revoked`
keep their previous behavior. This expiry extension is distinct from revoke or
rotation: the old token remains valid until its original expiry.

The test `rdv_renew::tests::cloud_vendored_renewal_vectors` runs the client's
production exchange, transcript/signature builder, HTTP transport, reply parser
and renewal actions against `test-vectors/rendezvous-renewal/renewal.json`.
That byte-identical corpus comes from cortexkit-cloud's immutable
`renewal-vectors-v1` tag (`35212bd0db6647fd805f26f4ef76e2269931452b`); its
provenance README records both published SHA-256 digests. The consuming test and
vendored-file scanner enforce those digests and the test asserts all 18 vectors
load (8 challenge, 10 renew). The server's deliberately invalid signature is
injected only into its negative wire-input case, after building a real proof.
`rdv_control::tests::cloud_vendored_renewal_websocket_vector` checks the published
close code/reason through the control parser and expiry recovery, including a
successful renewal before resuming dialing.

### 3.4 Revoke / rotate effects

In enforced accounts the old human-admin entrypoints first request a protected
removal (§3.6). These effects wait for the recorded removal decision and confirmation
from the credential-owning service that the exact target generation is disabled
and cannot be installed or published again (`owner_fenced:true`).

On device removal (`ck callosum devices remove`, CK app later) or token
rotation the DO atomically: bumps `token_version`, invalidates the old
token, persists the signed tombstone (removal only, §5.4), closes that
device's live control-WS (`4001 revoked`), invalidates unconsumed relay
grants, and **pushes a revoke RPC to every RelayDO holding a live pipe
for the device** (§7.5); pipes MUST close within 5 s of the push.
There is no two-valid-token window (design [#10]).

### 3.5 Updating capabilities

`PUT /v1/device/capabilities` with `Authorization: Bearer <device_token>`
and body `{capabilities:[<token>, …]}` replaces the caller's OWN registry
row's entire list. The caller is resolved from the authenticated device
token; the request cannot name another device. The list is required and
MUST satisfy §5.2, including sorted order and uniqueness; `[]` clears it.
A missing or malformed list is refused with HTTP 400 without changing the
row. The worker fans out the full updated row in a signed `registry_delta`
with `change:"updated"`, under the §5.2 coalescing rules. This metadata-only
update grants no admission or trust authority.

Replies (normative; every body is a JSON object, and a client decodes on
`error` only, never on `message` text):

| Status | Body | When |
|---|---|---|
| 200 | `{"ok":true}` | the list was stored |
| 400 | `{"error":"bad_request","message":…}` | malformed or non-UTF-8 JSON, a missing `capabilities` or any other top-level member, or a list that breaks §5.2 |
| 401 | `{"error":"auth_failed","message":…}` | missing or malformed bearer, failed MAC or claims, account mismatch |
| 401 | `{"error":"revoked","message":…}` | the device is removed or unknown, or the token id or version is no longer current |
| 401 | `{"error":"device_token_expired"}` | the token has expired; this is the one body with no `message` |
| 404 | `{"error":"not_found"}` | any method other than `PUT` |
| 500 | `{"error":"internal","message":"internal"}` | an internal fault |

There is no 403, 413 or 429 on this route. A client treats any other status,
or a body that is not one of these, as a transport fault and retries later.

### 3.6 Approval before a new computer gets access (frozen revision 3)

Readers ship before the cloud emits pending success. The first-ever enrollment is
active immediately; subsequent enrollments are `pending → active | cancelled`.
Losing every active device does not reset bootstrap. Pending means **no data-plane
access**: no device token, registry row, join event, signed device record, offers,
relay, worker-token/permit/lease, or authority to approve. Pending enrollment is
HTTP-only, never a hello/registry variant. No close code 4011 is introduced.
An active decision is collectable only when `access_ready` is true; cancellation
can still win before installation acknowledgement. Overdue pending remains pending.

An enrollment token is a separate seven-day status/collection credential, never a
device bearer and never accepted at `/v1/ws`. Save it and the enrollment id beside
the credential file, owner-only, using a unique same-directory temporary file,
sync then rename. Do not write a device credential for pending. Foreground `enroll`
prints the locally derived code and asks the person to approve on another device.
It polls every 60 s ±20% jitter, backs off repeated transport failures to 300 s,
and honors the `Retry-After` floor. Ctrl-C leaves custody intact; a later
`enroll <credential-path> --key <path> [--resume]` resumes without human login.
Refresh proactively before seven days of uninterrupted waiting, or after the
service refuses an expired status bearer. Only refresh-challenge/refresh tolerate
expiry. Refresh may use the challenge's newer canonical enrollment version after
checking the exact account/id/roster/full keys/fingerprint: it authorizes no decision.
Immediately fetch status after refresh and replace the cached view. Collect and
withdraw still require the current view version. On approval collect with a
target-key possession signature, use
the normal credential/key installation journal, and delete the enrollment token
**only after successful installation**. Cancellation and permanent enrollment
refusals terminate waiting and delete the stored token; never infer activation.
Daemon health is `waiting_for_approval`, not broken; no control socket is attempted
for an enrollment matching both configured keys, even if an old credential file
exists. Neither the socket nor possession renewal may use that old credential.
A stale sidecar for other keys is ignored with one mismatch warning and cannot
disable the active computer. Successful installation replaces the credential and
deletes the matching sidecar, letting the ordinary control path resume.

All objects below are closed (no unknown/duplicate members) and responses are
`Cache-Control: no-store`. `retry_after_s` is an HTTP-only nonnegative JSON integer
exception to §1.2's no-number rule; versions, generations and times remain strings.
Ids are canonical uppercase ULIDs (`[0-7][0-9A-HJKMNP-TV-Z]{25}`). Keys/fingerprints
are 64 lowercase hex; signatures are 128 lowercase hex. Counters/times are canonical
unsigned decimal strings at most 9007199254740991, with positive versions and
approval/owner generations. Lifecycle generation may be zero. The new nonce is
32 bytes in canonical unpadded base64url (43 characters), unlike enroll's hex nonce.
The server alone checks expiry/spend against its own clock; clients fetch, compare
echoed context, reconstruct and sign at once, never comparing to local wall time.
After `challenge_expired`/`challenge_spent`, refetch/re-sign at most once, then report
the refusal. Changed card context requires redisplay/confirmation, not substitution.

The following templates quote the frozen shapes. X25519 is present only for
rendezvous targets, **absent, not null**, for machine targets in combined views.
No server supplies a verification code.

```text
EnrollmentView = {enrollment_id,account,roster,device_id,fingerprint,
 ed25519_pubkey_hex,x25519_pubkey_hex,device_name,platform,signin_method,
 created_at_ms,activate_after_ms,state,state_version,installation_acknowledged,
 access_ready,automatic_hold,predecessor,projection_failure}
PredecessorView = {device_id,approval_generation,approval_fingerprint}
PossessionChallenge = {purpose,challenge_id,nonce,expires_at_ms,account,
 lifecycle_generation,enrollment_id,enrollment_version,target_approval_generation,
 owner_generation,target_roster,target_device_id,target_approval_fingerprint,
 ed25519_pubkey_hex,x25519_pubkey_hex,transcript}
ActionContext = {action,target_roster,target_approval_fingerprint,enrollment_version}
ActionChallenge = {challenge_id,nonce,expires_at_ms,account,lifecycle_generation,
 enrollment_id,enrollment_version,action,target_roster,target_device_id,
 target_approval_fingerprint,ed25519_pubkey_hex,x25519_pubkey_hex,approver_roster,
 approver_device_id,approver_generation,actor_key_id,predecessor,transcript}
ActionProof = {challenge_id,signature}
RemovalView = {removal_id,account,target_roster,target_device_id,
 target_approval_generation,target_approval_fingerprint,ed25519_pubkey_hex,
 x25519_pubkey_hex,kind,device_name,platform,signin_method,created_at_ms,
 execute_after_ms,state,state_version,automatic_hold,owner_fenced,external_cleanup_pending}
RemovalChallenge = {challenge_id,nonce,expires_at_ms,account,lifecycle_generation,
 removal_id,removal_version,action,kind,target_roster,target_device_id,
 target_approval_generation,target_approval_fingerprint,ed25519_pubkey_hex,
 x25519_pubkey_hex,actor_roster,actor_device_id,actor_approval_generation,actor_key_id,transcript}
```

Enrollment state is `pending|active|cancelled`. `predecessor` is null for an
addition, or the closed object `PredecessorView` naming the exact device being
replaced (CLOUD device-approval design r3.2 §5); approval also retires that
predecessor, which MUST be displayed. It has no other members: no roster, name or
public keys. The enclosing `EnrollmentView`'s or `ActionChallenge`'s roster
selects the `device_id` grammar (rendezvous: 64 lowercase X25519 hex; machine:
canonical key ULID); `approval_generation` is a positive canonical decimal string
and `approval_fingerprint` is 64 lowercase hex under F. Cross-roster replacement is
forbidden. Because the predecessor's keys are never sent, a client recomputes no
code for it; the card shows the id and a prefix of the approval fingerprint.
Transcript A takes its three predecessor fields only from
`ActionChallenge.predecessor`, as literal `-` three times when that is null and
otherwise exactly `device_id`, `approval_generation` and `approval_fingerprint`; a
challenge whose predecessor differs from the view's is refused before signing.
`projection_failure` is null or
`enroll_limit|backlog_capacity|replacement_conflict|invalid_projection`.
`automatic_hold` is null or
`coverage_incomplete|security_email_unavailable|recipient_unusable|capacity_unavailable`.
`signin_method` is stored provenance `email|github|passkey|apple|google|legacy_unknown`,
never inferred from a JWT; `legacy_unknown` is backfill only. Removal kind is
`revoke|rotate-token` (machine only supports revoke), state is
`pending|cancelled|retiring|removed|rotated|superseded`; cleanup fields are booleans.

Frozen rendezvous route inventory (all success HTTP 200; GET has **no body**).
E = enrollment bearer scoped to the id/target; RD = active installed rendezvous
device bearer, never human login; H = existing human bearer; S = bearer-free self
tuple lookup, with stored-key D signature required before mutation.
P names the target computer's Ed25519 possession proofs (`collect`, `refresh`,
`withdraw`); A names an active computer's Ed25519 enrollment approval/cancel proofs;
D names an active computer's Ed25519 removal authorize/cancel proofs. These proof
families and their domain-tagged transcripts are distinct from ordinary enrollment
and device-token renewal.

| Method and path | Auth | Exact request JSON | Exact success JSON |
|---|---|---|---|
| GET `/v1/device/enrollments/:id` | E | No body | `{"enrollment":<EnrollmentView>,"retry_after_s":60}` |
| POST `/v1/device/enrollments/:id/proof/challenge` | E; expiry tolerated only for refresh | `{"purpose":"<collect, refresh or withdraw>"}` | `<PossessionChallenge>` |
| POST `/v1/device/enrollments/:id/collect` | E + P | `{"challenge_id":"<ULID>","ed25519_sig_hex":"<128-hex>"}` | Active enrollment union variant (§3.3) |
| POST `/v1/device/enrollments/:id/refresh` | E, expiry tolerated + P | `{"challenge_id":"<ULID>","ed25519_sig_hex":"<128-hex>"}` | `{"enrollment_token":"<opaque>","expires_at_ms":"<ms>"}` |
| POST `/v1/device/enrollments/:id/cancel` | E + P withdraw | `{"challenge_id":"<ULID>","ed25519_sig_hex":"<128-hex>"}` | `{"enrollment":<EnrollmentView>}` (`cancelled`) |
| GET `/v1/device/approvals` | RD | No body | `{"enrollments":[<EnrollmentView>],"cursor":null}` |
| POST `/v1/device/approvals/:id/challenge` | RD | `{"action":"<approve or cancel>","target_roster":"<roster>","target_approval_fingerprint":"<fingerprint>","enrollment_version":"<decimal>"}` | `<ActionChallenge>` |
| POST `/v1/device/approvals/:id/approve` | RD + A approve | `{"challenge_id":"<ULID>","signature":"<128-hex>"}` | `{"enrollment":<EnrollmentView>}` (`active`, possibly not yet ready) |
| POST `/v1/device/approvals/:id/cancel` | RD + A cancel | `{"challenge_id":"<ULID>","signature":"<128-hex>"}` | `{"enrollment":<EnrollmentView>}` (`cancelled`) |
| GET `/v1/device/removals` | RD | No body; optional `cursor` query | `{"removals":[<RemovalView>],"cursor":<string or null>}` |
| POST `/v1/device/removals/self/challenge` | S | `{"account":"<ULID>","target_roster":"rendezvous","target_device_id":"<X25519 hex>","actor_key_id":"-","kind":"revoke"}` | `<RemovalChallenge>` (`authorize`, version `"1"`) |
| POST `/v1/device/removals/self` | S + D self-revoke | `{"challenge_id":"<ULID>","signature":"<128-hex>"}` | `{"removal":<RemovalView>}` (`retiring` or `removed`) |
| POST `/v1/device/removals/:id/challenge` | RD | `{"action":"<authorize or cancel>","removal_version":"<decimal>","target_approval_fingerprint":"<fingerprint>"}` | `<RemovalChallenge>` |
| POST `/v1/device/removals/:id/authorize` | RD + D authorize | `{"challenge_id":"<ULID>","signature":"<128-hex>"}` | `{"removal":<RemovalView>}` (`retiring`, `removed` or `rotated`) |
| POST `/v1/device/removals/:id/cancel` | RD + D cancel | `{"challenge_id":"<ULID>","signature":"<128-hex>"}` | `{"removal":<RemovalView>}` (`cancelled`) |
| POST `/v1/device/revoke` or `/v1/device/rotate-token` (amended) | H | `{"x25519_pubkey_hex":"<64-hex>"}` | `{"status":"pending","removal":<RemovalView>}` or `{"status":"retiring","removal":<RemovalView>}` or completed local `{"ok":true}` |

Removal lists are combined-roster, ordered `(created_at_ms,removal_id)`, 50/page,
with account-bound opaque cursor. Self-revoke needs no unexpired device bearer.
Other-device revoke/rotation starts at the unchanged H admin route, then the
second computer authorizes the returned id with D. No invented signed initiation
route or signature members in admin bodies. Same-target rotation needs another
device or the protected delay; ordinary possession renewal is not admin rotation.
Before any network call for initiation, the CLI looks up the exact X25519 id in
its local account-bound, signature-verified registry projection, recomputes F from
both keys, shows the name/platform and requires the code retype. Missing keys,
membership, matching account-signing-key binding, or a tombstone require daemon
sync and send nothing. The returned RemovalView must match those confirmed keys
and fingerprint before D authorization; no second retype is needed. Legacy H
`{ok:true}` is reported plainly as already completed, on a cloud that does not yet
hold removals for approval. Its code comparison still precedes the H request.
The additive local store migration is version 51; rollback must use a binary
supporting that schema. Full-key projection writes share the verified registry
transaction; withdrawal, omission and tombstoning clear keys. A key-identity
change invalidates cards just as it invalidates QR membership.

The CLI surface is `devices list|approve <id>|cancel <id>|remove <x25519 hex>
[--rotate-token]|remove --removal <id>|removal-cancel <id>` with `--credential`,
`--key`, and `--control-url`. Other-device initiation additionally requires
`--account-file` (owner-only, nonempty human bearer). Names never select a target.
`--store` (or the normal daemon store resolution) selects the local registry copy.
CLI active-device operations reuse possession renewal before the HTTP facade; self
revoke remains bearer-free and does not require that renewal.
The local `callosum.device_approvals_read` and `callosum.device_approval_answer`
operations instead use the current device token as-is. These routes need a valid,
unexpired active installed rendezvous device bearer, not a newly renewed token.
Mutations also need their own fresh enrollment approval/cancel (A) or removal (D)
challenge proof. Only HTTP 401 `device_token_expired` triggers one
possession renewal and one retry. HTTP 401 `revoked` (including a stale token id or
version) refuses without renewal. Reads, answer preflight and answer submission
share the daemon timer's renewal instance, including its retry deadline and token
reuse. Caller authorization and params precede preflight; code/context validation
and operator confirmation precede action signatures. An expired preflight may
renew possession before the code check, but never approves the answer. Renewal
refusals use `fed_device_approval_refused` with `cloud_code`, `http_status` and
`retry_after_s`, including the remaining delay on a backed-off retry.
`withdraw <credential-path> --key <path>` cancels this computer's own enrollment.
Cards show bounded untrusted names as escaped text, platform, stored sign-in
method, creation time, state, full id and the locally computed 12-digit code in
three groups of four. Approval says **"Turns on by itself at <time> unless
cancelled"**, with any hold and provisional/lower-bound explanation beside it.
Approve and removal authorization require retyping the target device's 12 digits;
`y` is never sufficient. Resolved cards have no actionable confirmation.

F is SHA-256 over the exact UTF-8 pipe string
`ck-device-fingerprint-v1|rendezvous|<x25519_hex>|<ed25519_hex>` or
`ck-device-fingerprint-v1|machine|<ed25519_hex>`. The full lowercase digest is the
approval fingerprint. The first eight digest bytes as big-endian u64 modulo
1000000000000 give 12 zero-padded digits displayed `dddd-dddd-dddd`. This is not
the legacy machine key fingerprint. Recompute from full keys and refuse mismatch.
The enrollment-action (A), target-possession (P) and removal-action (D) signatures
use the revision-3 typed builders and byte-for-byte published vectors in
`test-vectors/device-approval/rendezvous.json` (tag `device-approval-vectors-v1.1`),
raw Ed25519 UTF-8, no additional hash. Every signing input comes from the fetched
challenge, never guessed counters/ids. Echoed account, target id/roster, full keys,
approval fingerprint, operation id/version, actor and action/purpose MUST match the
requested/displayed context; returned `transcript` MUST equal reconstruction.

New refusal bodies are exactly `{"error":"<code>"}`, with integer `retry_after_s`
only on retryable 429/503 and matching `Retry-After`. Existing enroll/admin parser
and authentication names remain unchanged. Common new route refusals:

| HTTP | Codes | Client action |
|---|---|---|
| 400 / 413 | `invalid_request` / `payload_too_large` | Refuse unchanged context |
| 401 | `auth_failed`, `signature_invalid`, `approver_removed` | Refresh expired enrollment credential only through P refresh; otherwise refuse |
| 403 | `device_pending`, `device_approval_required`, `signin_context_required`, `account_not_active` | Pending collect waits; no human-login bypass; account lifecycle failure is terminal |
| 404 | `enrollment_not_found`, `removal_not_found` | Missing or inaccessible, no cross-account disclosure |
| 409 | `challenge_expired`, `challenge_spent`, `enrollment_conflict`, `enrollment_cancelled`, `enrollment_already_active`, `approver_changed`, `sequence_exhausted`, `removal_conflict`, `removal_already_decided` | Fresh challenge at most once for expired/spent; otherwise refresh view/report refusal; cancellation is terminal |
| 429 | `rate_limited`, `pending_limit`, `challenge_limit`, `enrollment_cooldown` | Supplied delay only |
| 503 | `approval_unavailable`, `account_check_unavailable`, `activation_pending` | Retry without provisional access |

Status GET returns a successful cancelled view. Collection while pending is 403
`device_pending`; projection lag is 503 `activation_pending`; cancelled collection
is `enrollment_cancelled`. Cancellation after installation acknowledgement requires
removal (`enrollment_already_active`). Exact committed proof replay returns the
stored result, never a second operation. Machine routes and phone P-256 action-key
registration are separate clients; this computer client does not implement them.
The control-notice capability is advertised only by builds implementing §5.7.

## 4. Control WebSocket

- `GET /v1/ws` with subprotocol `rdv-v1`, `Authorization: Bearer
  <device_token>`. The Worker validates the token shape and routes to
  the DO; the DO sends a `hello_challenge` (challenge row per §2.4) and
  the device answers with the dual PoP over the `hello` context (§2.3).
  Wrong/expired proof → close `4003 auth_failed`. Token version stale →
  `4001 revoked`.
- After hello the DO sends `registry_snapshot` (the A-C2 session
  barrier — always the first server_seq frame) followed by freshly
  dispatched backlog intents: undelivered tombstones and join events, and current
  approval/removal/merge notices for capable readers (§5.7)
  (retention per §5.5; persisted rows are unsigned intents, signed at
  dispatch per A-C2 — never pre-signed stored envelopes).
- One control-WS per device: a second successful hello closes the first
  (`4002 superseded`) — last-in wins.
- **Seq discipline:** every device→DO message carries `seq` (canonical
  decimal string at most 9007199254740991 = 2^53 − 1, the same bound as the
  §3.6 counters; a larger value is a protocol error in either direction, and
  the same bound applies to `server_seq`), monotonic **per WS session**,
  starting "1"; the DO's
  last-seen resets with each new proven session — replay across
  sessions is foreclosed by the hello challenge, not the seq).
  `seq ≤ last_seen` → close `4008`. Post-hello AccountDO→device control
  messages carry `server_seq` — **monotonic AND CONTIGUOUS PER RECIPIENT
  DEVICE** (amendment A-C2; was "per account", which cannot support gap
  detection: targeted messages consume account-global numbers other
  devices never see, so every offer/grant/refusal would read as a false
   gap elsewhere). Scope: `hello_challenge` (pre-auth), RelayDO messages
   (`relay_ready`, relay challenges), and HTTP-response payloads are
   OUTSIDE the server_seq domain.

   PARTICIPATING FRAME KINDS (normative, exhaustive). A frame kind either
   consumes a sequence number from the per-recipient counter or it does
   not; there is no third category, and a participating frame MUST be
   cursored by the client even when it discards the contents.

   | frame kind | participates |
   | --- | --- |
   | every `signed` payload (`registry_snapshot`, `registry_delta`, `tombstone`, `connect_offer`, `connect_accepted`, `device_joined`, `device_joined_receipt`, `resync_required`, `epoch_push`, `device_approval_pending`, `device_approval_resolved`, `device_removal_pending`, `device_removal_resolved`, `device_merge_pending`, `device_merge_resolved`) | YES |
   | `relay_grant` (plain, unsigned) | YES |
   | `refusal` (plain, unsigned) | YES |
   | `hello_challenge`, `relay_challenge`, `relay_ready` | NO (connection-scoped handshake frames) |
   | `pong` (the DO's WebSocket-layer auto-response to a text `ping`, sent outside the dispatcher at any time, even before the barrier) | NO |

   Being plain rather than signed does NOT imply exclusion: `relay_grant`
   and `refusal` are both unsigned and both allocate from the dispatch
   queue (`sendRefusal` enqueues an intent exactly as a grant does).

   `server_seq` sits inside each signed payload, not on the envelope, and
   the worker sets it on every dispatched payload, `epoch_push` included
   (§6.4.1). A client reads the cursor from the payload.

   A client that skips the cursor for a participating kind leaves
   `expected_next` un-advanced, so the NEXT frame reads as a gap and
   forces a full registry resync. This degrades worst exactly when it
   matters least — refusals cluster when the dial ladder is falling
   through rungs on a poor link, so the spurious resyncs land on a
   metered, high-latency connection in bursts.

   Normative rules:
  - COUNTER: one durable counter per (account_id, recipient
    x25519_pubkey), surviving reconnects and control-session
    supersession. A new pubkey (including a re-enrollment under a new
    pubkey) starts at 0; the first dispatched message is `1`.
  - DURABLE DISPATCH QUEUE (the atomicity mechanism — the DO actor is
    NOT atomic across awaits; async signing opens the input gate, so
    assign-then-sign-then-send MUST be a persisted state machine, not an
    in-memory sequence): (1) in ONE synchronous SQL transaction, reserve
    n = counter+1 — the durable per-recipient HIGH-WATER advances at
    RESERVATION — and insert the dispatch-intent row (recipient, n,
    session_generation, UNSIGNED payload intent) — no await between
    reserve and commit; (2) materialize the FINAL WIRE BYTES for exactly
    that head row (sign for enveloped types; serialize for plain types
    alike) and persist them to the row under a CAS/version check;
    (3) send only the persisted bytes; NEVER dispatch n+1 to a recipient
    while its n is pending; (4) RETIRE THE HEAD ROW ONLY (advance/delete
    that row, nothing else) after the local ws.send call succeeds. A
    crash between steps may re-deliver an EXACT DUPLICATE n (same
    bytes) — never a gap, never different payload bytes under the same
    n. Persisted backlog/queue rows are UNSIGNED intents; final bytes
    are materialized only at dispatch (a pre-signed stored envelope
    would freeze a server_seq before dispatch order is known).
  - SESSION ROLLOVER (generation fencing — what happens to a pending
    queue when the control session dies or is superseded):
    `session_generation` is DURABLE (persisted with the recipient's
    counter row). A new proven hello runs ONE synchronous transaction:
    bump the generation, fence all old-generation intent rows, and
    reserve the new barrier snapshot's number under the new generation.
    The materialize-CAS and the send step are both PREDICATED on the
    row's generation being the active one — a stale old-generation
    signing completion (its await landing after supersession) fails its
    CAS and cannot dispatch. Old-generation rows are FENCED: their
    reserved numbers are BURNED — never sent; legal because the cursor
    is per-session and seeds from the barrier snapshot, so the
    recipient never observes the hole. (Burning is a ROLLOVER-ONLY
    event: a same-generation crash never burns — the dispatcher resumes
    the durable head per the crash rule above.)
    EXHAUSTIVE fencing disposition — every dispatched class:
    * of_seq-bound (refusals, the OPENER's relay_grant): DROPPED with
      their session (a replay onto a new session would correlate to
      the wrong request).
    * Signaling without of_seq (`connect_offer`, `connect_accepted`,
      the TARGET's unsolicited relay_grant): DROPPED — they answer a
      live signaling exchange whose peers re-drive it (offer expiry /
      dial failure / relay_open retry are the recovery paths, exactly
      as if the message were lost in flight).
    * Backlog-sourced logical state (`tombstone`, `device_joined`,
      JOIN-EVIDENCE-backed device_joined redeliveries — §5.5; and the six
      approval/removal/merge notices — §5.7): NOT
      lost — the durable SOURCE rows (§5.5 delivery state + evidence
      sidecar, or the durable notice inbox for §5.7) survive; after the new
      session's barrier snapshot the dispatcher REMATERIALIZES fresh intents from source state under
      the new generation with fresh numbers.
      Rematerialization is IDEMPOTENT by construction: dedup key
      (recipient, generation, source-kind, source-id) — a crash
      between generation bump and rematerialization just re-runs the
      source scan; a sent-but-unretired old head rematerializes too,
      which is AT-LEAST-ONCE backlog delivery with fresh numbers
      (explicitly legal; NOT a same-n different-bytes violation — that
      rule constrains one n, not one logical item).
    * `device_joined_receipt`: DROPPED — a receipt's source is the
      (recipient, join_event_id) delivery-row state itself. If the ack
      mutated the row before the crash, the CLIENT recovers by
      re-acking (fresh receipt per A-C5 no-op semantics); the DO never
      rematerializes receipts.
    * `resync_required` and `registry_delta`/coalesced updates:
      superseded by the new barrier snapshot itself (the snapshot IS
      the resync; deltas rematerialize from current registry state
      only if newer than the snapshot, else nothing).
  - SESSION STALENESS (which intents may EVER cross sessions): none.
    Intents are session-generation-scoped; only durable source state
    crosses sessions, via rematerialization.
  - CLIENT CURSOR (per-session, not persisted): after hello, the FIRST
    server_seq-carrying frame the DO sends MUST be a signed
    `registry_snapshot` — the session barrier; every backlog item,
    receipt, queued offer, and live message queues behind it. The
    client cursor is uninitialized until that snapshot verifies, then
    `expected_next = snapshot.server_seq + 1`. A server_seq-carrying
    frame that arrives before the barrier breaks this rule: the client
    does not act on it, closes, and reconnects for a fresh barrier.
    The snapshot embedded in
    the enrollment HTTP response is CURSOR-INERT: it carries account
    state but is outside the server_seq domain (its server_seq field,
    if present, MUST be ignored for cursor purposes; only a control-WS
    barrier snapshot seeds the cursor).

    **A consumer MUST NOT require that field's PRESENCE either — and
    the field IS retired: the server no longer emits it.** It was a
    placeholder `"0"` rather than a baseline — never a sequence number,
    never a position, nothing derivable from it. Two independent
    implementations of this reply each built a guard around it anyway:
    one reading it as a cursor seed, one asserting it is present and
    numeric as a "documented shape" check. Both encoded the EMISSION
    rather than this document.

    The retirement order was fixed by which side refuses first: every
    consumer first accepted its absence, that build reached every
    fielded device (confirmed by ancestry against the installed iOS
    build), and only then did the server stop emitting it. A server
    that drops a field while a consumer still requires it turns every
    enrollment into a hard failure — which is why the emission outlived
    its meaning by three weeks.

    **The general rule this instance is an example of:** a field a
    specification says MUST be ignored is a field consumers will build
    on anyway, because a signed payload carrying a plausible value is
    indistinguishable from one carrying a meaningful one. Prefer not
    emitting it to documenting that it means nothing.
  - GAP: on `server_seq > expected_next`, verify the signature FIRST;
    if valid, do not act on the frame or any subsequent non-snapshot,
    close, reconnect, and reconcile the fresh session's barrier
    snapshot as authoritative (§5.5 resync semantics — including
    treating locally-known peers absent from it as tombstoned-
    equivalent). EXCEPTION: a VERIFIED signed `registry_snapshot`
    arriving with any server_seq is always authoritative — it resets
    the cursor (below) and ends the quarantine without a reconnect.
    Plain (unsigned) frames have no signature to verify: a plain frame
    at a gap is quarantined by sequence alone. Regression (`≤` last
    seen) or an exact duplicate → drop + count, never act — EXACT
    DUPLICATE means byte-identical to the already-acted-on frame at
    that n (the dispatcher crash-redelivery case); a DIFFERENT payload
    at an already-seen n is a signing-authority violation → drop,
    count, close.
    PRECEDENCE: the exact-duplicate rule is checked BEFORE the snapshot
    exception. A byte-identical redelivery of an already-acted-on n is
    dropped even when it is a `registry_snapshot`, so a dispatcher crash
    redelivery never re-applies a snapshot. A verified snapshot that
    differs from the frame seen at that n, or arrives at an n not seen,
    is authoritative under the exception.
  - An authoritative `registry_snapshot` RESETS the recipient cursor:
    `expected_next = snapshot.server_seq + 1`, even across a gap;
    backlog items are freshly dispatched (new contiguous numbers)
    AFTER the snapshot, never replayed with pre-snapshot numbers.
- Heartbeat: WS ping/pong per platform; the DO may hibernate.
  Signaling budgets (§6.4) absorb cold wake.

## 5. Signed account state

### 5.1 Signature envelope

Every DO→device message asserting account state is wrapped:

```jsonc
{
  "type": "signed",
  "key_id": "…",
  "payload": { "type": "registry_delta", … },
  "sig_hex": "…"     // Ed25519(account key, SHA-256(canonical(payload)))
}
```

Devices MUST verify `key_id` against the pin (§2.2 lockout on
mismatch), re-canonicalize `payload`, and verify. Failure → drop,
count, never act. **Enveloped types:** `registry_snapshot`,
`registry_delta`, `tombstone`, `connect_offer`, `connect_accepted`
(Oracle 7 — accepts assert candidate state and are signed in v1),
`device_joined`, `device_joined_receipt` (asserts backlog delivery
state — A-C5), `resync_required` (asserts backlog validity — an
unsigned resync would let a MITM force clients into snapshot churn),
`epoch_push` (asserts that the worker verified the CKCRED JWS it
carries; §6.4.1), `device_approval_pending`, `device_approval_resolved`,
`device_removal_pending`, `device_removal_resolved`, `device_merge_pending`,
`device_merge_resolved` (assert current operation state; §5.7).
The ck-bus-only `hub_descriptor` (§6.4.2) uses the same signed envelope;
callosum never verifies or forwards it.
**Plain types** (no account-state assertion): `hello_challenge`,
`relay_grant` (integrity: the grant is only usable with the device's
own PoP; a forged grant fails at the relay), `refusal`, pongs.

### 5.2 Registry

Entry per design §5.2 (pubkey, name, platform, candidates with
kind/addr/generation/observed_at_ms/expires_at_ms, last_seen_ms,
online) plus `ed25519_pubkey_hex`, `reenrolled_after_tombstone`, and
`capabilities`.
Rules:

- `capabilities` is an optional array of at most 8 strings. Every token
  MUST match `^[a-z][a-z0-9-]{0,31}$` (1–32 ASCII bytes). Tokens MUST be
  unique and sorted ascending by byte order. Receivers MUST refuse a
  non-array, non-string element, malformed token, duplicate, unsorted list,
  or list over the limit; they MUST NOT sort, deduplicate, or normalize it.
  Absence means `[]`. Readers MUST accept unknown well-formed tokens and
  ignore their meaning rather than refuse the row.
- `fed-serve` means the device runs a fed-wire listener that accepts paired
  dials. Like `platform`, capabilities are advisory, worker-attested routing
  hints, NEVER admission or trust gates. They do not prove reachability or
  a peer's identity. A dialing phone still pins the serving peer's static
  X25519 transport key at pairing and authenticates the transport against
  that pin; a capability cannot replace pairing or widen trust.
- **Deployment order:** deploy readers (callosum and the iOS SDK) before
  the worker emits `capabilities` in any row, including snapshots, deltas,
  and join notifications. Older strict row readers refuse the new field.
  Clients send capabilities at enrollment or via §3.5 only after the worker
  supports them. Absence remains valid throughout the rollout.
  Callosum announces `fed-serve` at enrollment and reconciles it on each control-WS connect.
- The `public` candidate is server-stamped from the control-WS's
  observed source IP + the device's advertised listen port (§5.6); a
  device-supplied `public` is overwritten unconditionally (design #9).
- A device's writes touch only its OWN row (R6). The updating device
  receives its canonical self-row immediately; peer fan-out is coalesced
  to at most one `registry_delta` per device per 10 s window (later
  updates supersede in place, flush at window end) — design [#15].
- `generation` (decimal string) increments per accepted candidate-set
  write; deltas carry the full new candidate set.
- Device cap: 50 per account (`enroll_limit`). Registry reads exist
  only as signed snapshot/deltas over the WS.

### 5.3 `registry_delta` / `device_joined`

Delta: `{device (full row), change: "added"|"removed"|"updated"|
"online"|"offline"}`. Removal deltas accompany (never replace) the
tombstone. `device_joined` is emitted on every new enrollment, retained
in the backlog (§5.5), and MUST be surfaced by clients as an
un-dismissible notice until acknowledged (`ck callosum devices` banner +
`devices ack <fp>` — design [#17]).

**Join acknowledgement (amendment A-C5).** Every `device_joined` carries
a stable `join_event_id` (ULID, minted once per enrollment EVENT — a
re-enrollment of the same pubkey mints a NEW id, so fingerprint alone is
never the ack key). The client acks with `device_joined_ack {type, seq,
join_event_id}`. A replayed backlog row stored before `join_event_id` existed can
arrive without one; it can be neither stored nor acknowledged, so the client
drops that frame (consuming its server_seq), logs it once per device, and
keeps the session rather than closing into a reconnect-and-replay loop. Semantics:
- IDEMPOTENCE lives in the BACKLOG MUTATION, not in receipt bytes: every
  syntactically valid ack with a fresh transport `seq` gets a FRESHLY
  DISPATCHED `device_joined_receipt {type, server_seq, join_event_id}`
  through the A-C2 dispatcher (next server_seq — never a cached/replayed
  receipt, which a post-snapshot cursor would reject as a regression and
  permanently wedge the client outbox). Replaying the same transport
  frame (`seq ≤ last_seen`) still closes `4008`.
- AUTHORITY (§8.2): an ack may mutate ONLY delivery rows addressed to
  the proven sender — the key is (proven recipient, join_event_id).
  Unknown or already-acked ids are recipient-scoped NO-OPS that return
  the same indistinguishable success receipt (no existence bit leaks:
  probing another device's join_event_id is a no-op with a success
  receipt, and can never mutate another recipient's row).
- The client's durable ack outbox clears a row ONLY on a receipt for
  that join_event_id. A CLI ack addressed by fingerprint acks ALL
  pending join events for that fingerprint (client maps fp → pending
  join_event_ids).

### 5.4 Tombstones

`{type:"tombstone", x25519_pubkey_hex, enrollment_id, generation,
issued_at_ms}` — signed. Device obligations on receipt (design [C#7];
enforcement fed-module slice D): persist locally append-only keyed
pubkey+generation (survives restart, outlives registry state), close
live Noise sessions to that pubkey, refuse future handshakes, honor
over any static profile `addr`, invalidate outstanding relay grants
toward it. Ack: `tombstone_ack {seq, x25519_pubkey_hex, generation}` —
scoped to the acking device (Oracle 8). A device also acks a tombstone it
refuses to store permanently, keeping the refusal in force: a different
payload (`enrollment_id`, `supersession_generation` or `issued_at_ms`) for a
pubkey+generation it already holds, which keeps the first stored record, or
one that fails local validation; it withholds the ack after a storage
failure it will retry, and a redelivery of the stored payload in a new
envelope is an idempotent replay.

### 5.5 Backlog retention and compaction (Oracle 16)

Per-recipient delivery state: each backlog item (tombstone,
device_joined) is retained until the recipient acks it or **90 days**,
whichever first; the ≥30-day design floor is met with headroom.
Delivery rows for `device_joined` key off `join_event_id` (A-C5);
unacked join notices share the tombstone eviction protection (evicted
only by the 90-day rule, never by quota pressure).
Compaction: acknowledged tombstones compact to the highest generation
per pubkey (the tombstone FACT is permanent in the device-record table;
only backlog delivery rows compact). A device offline beyond 90 days
MUST, on next hello, receive `resync_required` instead of a backlog:
it re-fetches the full signed snapshot and MUST treat any live session
to a pubkey absent from it as tombstoned-equivalent (close, refuse)
until re-discovered. Account backlog quota: 10k rows; hitting it evicts
oldest-acked first, never unacked tombstones (unacked tombstones are
evicted only by the 90-day rule, which then forces resync semantics).
**Saturation (A-C5 gate fix — one atomic admission ladder; the eviction
protections above are the NORMAL-OPERATION rule, and this ladder is the
sole exception path):** admission precedes mutation, and each admission
runs the ladder atomically with the mutation it admits.
- ENROLL / RE-ENROLL (needs a protected `device_joined` fan-out): evict
  acknowledged rows (oldest first); if the fan-out still cannot fit,
  REJECT atomically with a typed error — HTTP 429, body
  `{"error":"backlog_capacity"}` — the device set does not change, no
  partial fan-out persists. Enrollment NEVER evicts unacked rows. The
  admission count includes JOIN-EVIDENCE rows (below): an account
  cannot mint unbounded join obligations by cycling enroll/revoke.
- TOMBSTONE (never admission-rejected — revocation is the defensive
  action): evict acknowledged rows first; then DEMOTE oldest unacked
  `device_joined` delivery rows to JOIN-EVIDENCE rows (below —
  demotion, not loss: the notice obligation survives in the sidecar);
  then — only beyond the design envelope (>10k unacked revocations) —
  evict oldest unacked TOMBSTONE rows. The ladder is total: every
  admission either fits, fits-after-demotion/eviction, or (enroll only)
  rejects typed. Resync-marker stamping applies ONLY to the
  unacked-TOMBSTONE arm (join notices need no marker — their evidence
  rows redeliver the original notice; a revoked or re-enrolled
  device's join notice is NOT recoverable from any snapshot, which is
  exactly why the sidecar exists).
- **JOIN EVIDENCE (gate-r3 BLOCKER fix — eviction must not destroy the
  ackable obligation):** demoting an unacked join preserves a durable
  row {recipient, join_event_id, device:<the FULL original registry
  row as carried by the original device_joined>, issued_at_ms} in a
  sidecar OUTSIDE the 10k backlog quota (bounded: demotion CONVERTS an
  already-admitted obligation, never creates one — only enrollment
  increases the count, and enrollment admission counts evidence rows;
  the 90-day rule applies to evidence rows too). Evidence rows stay
  ACKABLE (`device_joined_ack` by join_event_id; ack deletes the row)
  and are REMATERIALIZED after every session barrier as the ORIGINAL
  `device_joined` (original join_event_id + original device payload,
  fresh server_seq + fresh signature at dispatch). A rematerialized
  historical `device_joined` is NOTICE EVIDENCE ONLY: it MUST NOT
  overwrite registry truth from the barrier snapshot or deltas — it
  neither resurrects a revoked device nor overwrites a same-pubkey
  re-enrollment's current row; clients surface the notice and take
  device state exclusively from snapshot/delta reconciliation. This
  closes the enroll→act→revoke laundering hole: a snapshot cannot
  carry the notice (the revoked device is absent from it, and a
  same-pubkey re-enrollment is not "never-before-seen"), so the
  un-dismissible §5.3 obligation rides the rematerialized
  device_joined itself — revocation never erases the evidence that a
  device joined.
- Unacked-TOMBSTONE eviction (the beyond-envelope arm only) stamps the
  evicted row's RECIPIENT with a durable RESYNC GENERATION marker: at
  that device's next hello it receives `resync_required` semantics
  (full snapshot as authoritative truth) regardless of backlog age —
  revocation truth is preserved by §5.5 authoritative-absence
  reconciliation (a pubkey absent from the snapshot is
  tombstoned-equivalent); only push delivery degrades.

### 5.6 `candidate_update` (device→DO — Oracle 14)

**Optional per device, and a device that never sends one is conforming.**
Publication is what makes a device DIALLABLE; a client that only ever dials has
nothing to publish and correctly publishes nothing. The phone client is exactly
that and sends no `candidate_update` at all — its address changes with every
network it joins, it is unreachable from outside its NAT, and on cellular it has
no useful LAN address, so a published value would be stale within hours and
actionable by nobody.

Stated because the absence reads as a defect from the service side: a registry
row carrying only the DO-minted `relay` candidate looks like a device that
failed to publish, and it is a device that was never going to. **The row for a
dial-only client is COMPLETE at one relay candidate.**

A device that later needs to be dialled must publish, and per-network scoping
with a short expiry belongs with that change — a mobile client's LAN address is
worth minutes rather than the 24 h this section grants a stationary one.

```jsonc
{
  "type": "candidate_update",
  "seq": "…",
  "listen_port": "7841",              // decimal string; "0" = not listening
  "lan_candidates": [ {"addr": "192.168.1.34:7841"} ],  // ≤ 16 entries
  "public_candidates": [ {"addr": "203.0.113.7:7841"} ] // ≤ 16 entries, self-reported
}
```

The DO: validates LAN syntax (ip:port, private/link-local ranges only —
a public IP in `lan_candidates` is rejected `bad_request`), records the
device's `public_candidates` as `self_reported`, always includes the
`relay` candidate, assigns generation/observed_at/expires (candidate
expiry: 24 h without refresh), and immediately emits the signed canonical
row to the sender.

**The DO does NOT stamp an observed public candidate from the WS source
IP and `listen_port`.** An earlier revision did, and it was removed on
purpose (`.cortexkit/internal-docs/designs/f16-direct-wan-and-dial-latency.md`, "The
auto-inserted observed row goes"): `observed_ip:listen_port` is right only
for a listener sitting directly on a public address, and that host already
self-reports the address. Behind NAT the stamped row names a port nobody
mapped, and because `observed` dials first it costs every dialer a timeout.
A device learns its public address through the address echo instead. The
`observed` provenance stays in the vocabulary for the `relay` candidate and
for rows written before the change.
Delivery to peers is coalesced per §5.2; the 10 s window never delays
the sender's self-row.

**Candidate provenance (dual-stack fix).** Every stamped candidate
carries `provenance` (a MANDATORY field on every candidate kind,
including `relay`): `"observed"` (DO-authoritative — synthesized by the
DO, as with the always-present `relay` candidate, or a public row stamped
before the change above) or `"self_reported"` (from the
device's `public_candidates`/`lan_candidates`, recorded with syntactic
hygiene ONLY — no reachability validation). The `relay` candidate is
DO-synthesized and therefore `"observed"`; provenance never affects the
`lan → public → relay` dial ORDER (§6.5), only the `observed`-before-
`self_reported` ordering WITHIN the public class. Self-reporting is safe by
construction: the dialer's §6.5.1 hygiene bounds WHERE a dial goes, the
~2 s per-candidate timeout bounds cost, and the Noise handshake pins WHO
must answer — a wrong or malicious self-reported address times out or
fails the handshake and can never yield a session with the wrong peer
(the same reasoning already admits self-reported LAN). Rules:
- The DO applies §6.5.1 ranges to `public_candidates` (a private IP in
  `public_candidates` → `bad_request`). Its check that a `public_candidates`
  entry does not squat another device's `observed` candidate is inert now
  that no public `observed` rows are minted; it stays harmless for legacy
  rows.
- Dial order within the public class is `observed` first, then
  `self_reported` (§6.5). With no observed public rows minted, the public
  class is in practice self-reported only. A dual-stack server covers both
  address families by self-reporting each one.

### 5.7 Device approval, removal and merge control notices

This section freezes CLOUD's **device-approval design r3.2 §7, “Active-device
control notice”**, with the view definitions in that design's §5 and scalar/route
inventory in §14. These are server-authored account-state notices, not registry
deltas, pending `RegistryRow` objects, user-authored messages or approval actions.

Each of the following payloads is a **closed object**: every listed member is
required, no other member is allowed, and duplicate members are refused (§1.2).
This overrides §1.2's tolerance of unknown members in signed payloads: for these
six payloads and their embedded views, an unknown member is refused.
The `type` member is the literal in the first column; angle-bracket view names
mean actual embedded JSON objects, never strings.

| Payload `type` | Exact members, including `type` |
|---|---|
| `device_approval_pending` | `{type,notice_id,server_seq,enrollment:<EnrollmentView>}` |
| `device_approval_resolved` | `{type,notice_id,server_seq,enrollment_id,state,state_version}` |
| `device_removal_pending` | `{type,notice_id,server_seq,removal:<RemovalView>}` |
| `device_removal_resolved` | `{type,notice_id,server_seq,removal_id,state,state_version}` |
| `device_merge_pending` | `{type,notice_id,server_seq,merge:<MergeView>}` |
| `device_merge_resolved` | `{type,notice_id,server_seq,merge_id,state,state_version}` |

`notice_id` and each operation id are canonical ULIDs (§3.6). `state_version` is a
positive canonical unsigned decimal string, bounded as in §3.6, not a JSON number.
A pending notice's operation id and version are the embedded view's corresponding
id and `state_version`. Resolved `state` uses its operation's non-pending states:
approval `active|cancelled`, removal `cancelled|retiring|removed|rotated|superseded`,
merge `cancelled|closing|merged`.

`active` is not an irrevocable enrollment outcome: until installation is
acknowledged, a higher `state_version` may resolve the same enrollment as
`cancelled`. Readers retain the highest version per operation and log each newer
outcome once by `(notice_id,state_version)`. A delivered lower version is still
acknowledged but never replaces or re-presents newer state.

`EnrollmentView` and `RemovalView` have exactly the member sets in §3.6, as frozen
by design r3.2 §5 (“Common types and authentication” and “Removal, rotation, phone
registration and held links”). In particular, `predecessor` is null or exactly
`{device_id,approval_generation,approval_fingerprint}`. The enclosing roster selects
the predecessor device-id grammar. Neither nested roster nor nested target keys
are allowed. X25519 is required for rendezvous targets and absent (not null) for
machine targets. Clients validate every scalar and recompute the approval
fingerprint from the full target keys, refusing mismatches; they derive the
12-digit code locally (§3.6). No notice/view contains a server-supplied code,
credential, enrollment bearer, approval signature or account-link result token.

`MergeView` is the following closed object (design r3.2 §5, held links):

```text
{merge_id,primary_account,primary_lifecycle_generation,secondary_account,
 secondary_lifecycle_generation,state,state_version,created_at_ms,execute_after_ms,
 automatic_hold,owner_fenced,external_cleanup_pending}
```

Its ids/accounts are canonical ULIDs; lifecycle generations are nonnegative
canonical decimal strings, times are canonical decimal millisecond strings and
`state_version` is positive, all bounded as in §3.6. State is
`pending|cancelled|closing|merged`. `automatic_hold` uses §3.6's nullable closed hold
enum; `owner_fenced` and `external_cleanup_pending` are booleans. A merge view has
no target device keys or verification code.

All six payloads sit inside the ordinary §5.1 `signed` envelope
`{type:"signed",key_id,payload,sig_hex}`. `server_seq` is **inside the signed
payload**, never on the envelope. It is a canonical positive decimal string in the
§4 sequence domain and consumes one number from the same contiguous per-recipient
cursor as every other signed control payload. Signature verification, snapshot
barrier, duplicate/regression, gap and cursor advancement rules are exactly §4;
discarding a notice's presentation does not exempt it from cursor participation.

The durable notice inbox is the replay source, not stored signed envelopes.
Same-session dispatch-crash redelivery retains identical signed bytes/sequence
under §4. Logical retries retain the stable `notice_id`, operation id and
`state_version`. A new proven session gets its signed `registry_snapshot` barrier
first, then fresh dispatches of **current** pending/resolved notice state, with
fresh contiguous sequence numbers. Never rematerialize an obsolete actionable
pending card after its operation has resolved. The server replays current notice
versions for which it has not received a matching receipt acknowledgement, on
each new session after the barrier. This session replay is the only retry.

#### Receipt-only acknowledgements

These are the three closed device→server messages; every listed member is required
and nothing else is allowed:

| `type` | Exact members, including `type` |
|---|---|
| `device_approval_ack` | `{type,seq,notice_id,enrollment_id,state_version}` |
| `device_removal_ack` | `{type,seq,notice_id,removal_id,state_version}` |
| `device_merge_ack` | `{type,seq,notice_id,merge_id,state_version}` |

`seq` follows the ordinary device→server per-session §4 counter. Ids/version equal
the delivered notice's context; the server refuses an id member that does not
match the ack type or its notice. Repeating the same `(notice_id,state_version)`
ack is a no-op success; an ack for an older version is refused as stale.
Send an ack **after durable processing**, for every delivery (including a logical
replay already processed), with the same
`(notice_id,state_version)` context and a fresh session `seq`. The device persists
a seen-mark per `(notice_id,state_version)` so each card is logged/presented only
once: record the mark durably first, then ack. A crash after recording and before
acking costs a replay, another ack and no duplicate card log. A receipt means
only that the computer durably processed that notice version: never approval,
consent, cancellation, installation acknowledgement,
access readiness or permission to mutate an operation. Approval remains a
separate explicit signed CLI/phone action with fresh challenge context (§3.6).

Unlike `device_joined`'s receipt-retired ack outbox (§5.5), notice acks have no
server receipt and **no durable client ack outbox**. The server's unacknowledged
notice replay is the retry: a lost ack costs one more replay and one idempotent
ack, without logging the card twice. Nothing is retained client-side after the
ack except the durable seen-mark. Socket-send success is not proof of server
receipt, and never suppresses an ack when the notice is delivered again.

Emit the presentation before committing its seen-mark, then send the ack strictly
after the commit. Logging is not transactional with the database: a failed commit
or crash before commit may duplicate a warning on replay, which is preferable to
persisting a seen-mark for a warning that was never emitted.

Seen-mark retention is **client-local**, not an additional wire field or server
clock decision. Recording a `_resolved` notice drops that notice's pending marks
in the same transaction and keeps the resolved mark to suppress duplicate outcome
logs. Prune marks whose local receipt time is older than seven days. The local
clock is appropriate only because these marks control log-once: clock error can
cause a duplicate log line, never decide admission, consent or access.

#### Capability gate and readers-first rollout

Emit these six payloads only to recipient devices whose registry `capabilities`
include exactly `device-approval-v1` (§5.2 grammar unchanged). A build announces
this token through §3.5's sorted-union capabilities update only after its reader,
validation, cursor and receipt handling are implemented. Preserve other tokens,
including `fed-serve`. Readers and presentation paths ship before server emission
(design r3.2 §9.2); the capability alone does not attest phone action-key setup.
An old reader **never receives any of these frames**: it stays active and uses
email and the CLI/list upgrade prompt, not an unknown control frame or pending
registry row. Receiving a notice never performs an approval or other action.

## 6. Signaling

### 6.1 `connect_request` → `connect_offer`

Initiator A (per §6.5 — **the DO enforces the initiator rule**: a
`connect_request` from the lexicographically higher pubkey of the pair
is refused `not_initiator`, Oracle 8) sends `{type:"connect_request",
seq, to:"<pubkey hex>", offer_nonce:"<16B hex>"}`. The DO validates
rate limits (10/min source, 30/min target), target exists, not
tombstoned; then emits to B a **signed** offer:

```jsonc
{
  "type": "connect_offer",
  "from": "<A pubkey>",
  "candidates": [ …A's current candidate set, DO-stamped… ],
  "offer_nonce": "…",
  "snapshot_hash": "<SHA-256 hex of canonical(A's registry row)>",
  "issued_at_ms": "…",
  "expires_at_ms": "…"                  // issued + 30s
}
```

**Offline targets (Oracle 6):** if B is offline, the offer is queued
EPHEMERALLY — delivered only if B's hello arrives before
`expires_at_ms`, else purged server-side. Offers are never part of the
§5.5 durable backlog. The DO enforces expiry at delivery AND at accept
time; devices may display expiry but are never the authority.

### 6.2 Offer handling at the target

- From an unverified pubkey outside the local pairing window
  (design §5.6, fed-module slice D) → drop quietly, count locally.
- Otherwise answer: `{type:"connect_accept", seq, offer_nonce,
  candidates:[…]}` (no `to` field — the DO resolves the offer by
  `(offer_nonce, proven sender)`; a claimed addressee would violate R6).

**Pairing-window lifecycle (normative).** The window is PER-PEER, keyed
by the peer's full X25519 pubkey, held durably in the device's local
store (not the cloud): `ck callosum pair --peer <fp> --window <secs>` opens
(or replaces) that peer's window at `now + secs`; re-running replaces
the expiry; a failed verify-code comparison deletes the window; a
successful confirmation deletes it too (the peer is then `verified:
true` in the profile, which bypasses the window permanently — the
window exists only for the unverified interval of the ceremony). Expiry
is the sole authority; stale rows are inert. A profile edit that sets
`verified: true` propagates to a RUNNING daemon only on restart (live
profile reload does not exist yet); the pairing runbook step is
therefore confirm → restart the daemon.

### 6.3 Accept validation (anti-poisoning, design [#15])

The DO validates: `offer_nonce` matches a live, unexpired offer issued
TO the proven sender (single-use, consumed on first accept attempt);
`candidates` ⊆ B's CURRENT registry row (byte-equal canonical entries,
at accept time); sender and original initiator both still enrolled and
un-tombstoned. Violations → typed refusal to B, nothing to A. Valid →
A receives a **signed** `connect_accepted {from:"<B>", candidates,
offer_nonce, issued_at_ms}` (Oracle 7).

### 6.4 Budgets

Signaling deadline budget ≥ 5 s, decoupled from dialing; the
per-candidate dial timer (~2 s) starts on `connect_accepted` (design
[#13]). Cold-wake p99 measured in slice B against workerd WS
hibernation + eviction: 3 ms p99 (the DO cold-wake is negligible
against the ≥5 s budget and the WAN RTT that dominates dialing), so the
≥5 s signaling budget holds with wide margin.

### 6.4.1 `epoch_push` payload (normative)

```json
{ "type": "epoch_push", "jws": "<compact CKCRED JWS>", "server_seq": "<n>" }
```

The payload is account-signed like every other enveloped type. The
worker stores the backlog row as `{type, jws}` and sets `server_seq`
when it dispatches the row, so a delivered `epoch_push` always carries
the sequence it consumed, and the client advances its cursor as for any
other signed payload. Earlier text here said `epoch_push` carried no
`server_seq`; the deployed worker has always set it.

The CKCRED JWS is carried verbatim and the worker verifies it against
the account JWKS before fan-out, so a device MUST NOT attempt signature
verification (it holds no account JWKS); the signed rendezvous envelope
is the courier attestation. A device parses the compact JWS payload
segment for `{typ:"epoch_push", org, account, new_epoch, reason}` where
`reason` is one of `revoked`, `compromised`, `org_dissolved`. A `typ`
other than `epoch_push`, an empty `org`/`account`, or an unrecognized
`reason` MUST be refused (fail closed), never ignored.

`new_epoch` is the one claim here that is not a decimal string: the
credential producer emits it as a JSON number, and that number is its
canonical form. A device MUST accept a non-negative integer number no
greater than 2^53 − 1 (`9007199254740991`) and SHOULD also accept a §1.2
decimal string for older emitters; both mean the same epoch. Any other
value is refused: a fraction, an exponent or any float-typed spelling
(even `7.0`), a negative number, a number above 2^53 − 1, a non-canonical
decimal string, or another JSON type. The JWS payload is CKCRED's JSON,
not an rdv-wire signed payload, so §1.2's no-numbers rule does not apply
to it. Refusing the producer's own number would drop a revocation and
leave the device serving, so the tolerance is deliberate and limited to
this claim.

An epoch push is a membership-authority change for the RECEIVING
device's own org — not a peer registry update. A device with no
membership in the named org treats it as a logged no-op, and receipt is
never grounds to widen or reset local trust.

### 6.4.2 `hub_descriptor` payload (normative)

The rendezvous service's per-account signer (its AccountDO) produces an account-signed
descriptor telling a computer's ck-bus where a CortexKit-hosted NATS hub is.
It uses the usual signed envelope
`{type: "signed", key_id, payload, sig_hex}` (§5.1), with the strict JSON
and canonical-signature rules of §1.2. The payload members, shown in order,
are:

```json
{
  "type": "hub_descriptor",
  "account_ulid": "01K00000000000000000000070",
  "endpoints": ["hub-1.example.test:7422", "hub-2.example.test:7422"],
  "ca_spki_sha256": "abababababababababababababababababababababababababababababababab",
  "nats_account": "AAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB776S",
  "iat_ms": "1800000000000",
  "exp_ms": "1807776000000"
}
```

- `type` MUST be the literal string `"hub_descriptor"`.
- `account_ulid` is the account's ULID string.
- `endpoints` is an array of hub endpoint strings in `host:port` form,
  without a URL scheme.
- `ca_spki_sha256` is the SHA-256 digest of the hub CA's SubjectPublicKeyInfo,
  encoded as 64 lowercase hexadecimal characters.
- `nats_account` is the NATS account public NKey string (the uppercase
  base32 account key beginning with `A`, not a seed or credential).
- `iat_ms` and `exp_ms` are the issue and expiry times in milliseconds since
  epoch, encoded as §1.2 decimal strings, never JSON numbers.

ck-bus is the reader. It MUST use the account signing key pinned by callosum
at enrollment and served through `callosum.account_pin_read`, with no key
fetch. Callosum itself MUST NOT verify or forward hub descriptors.

A reader MUST apply these checks in order, stopping at the first refusal:

1. The envelope's `key_id` MUST match the pinned account signing key's
   `key_id`; otherwise refuse `wrong_key`.
2. Verify the envelope signature over the raw payload using that pinned
   key and the §1.2 rules; otherwise refuse `bad_signature`.
3. The payload's `type` MUST equal `"hub_descriptor"`; otherwise refuse
   `wrong_type`.
4. The payload's `account_ulid` MUST equal the reader's account; otherwise
   refuse `wrong_account`.
5. `now_ms` MUST be strictly less than `exp_ms`; otherwise refuse `expired`
   (equality is expired).

The order is fixed so every reader names the same refusal for the same bytes.
The shared TypeScript-produced cases are in
`test-vectors/rdv-wire/hub-descriptor.jsonl`.

### 6.5 Initiator rule (signaling layer only; normative here)

For any two devices on one account — verified or not — the
lexicographically lower X25519 pubkey is the sole `connect_request`
initiator, enforced server-side (§6.1) and client-side. The pairing
window gates willingness to ANSWER unverified offers, never initiator
selection. Dial order on accept: lan → public → relay, with the §6.5.1
candidate hygiene (fed-module slices C/D own enforcement).

Layer boundary (do not conflate with design §5.4 dial permission):
this rule governs only the cloud SIGNALING message — who may send
`connect_request` through the AccountDO. It does NOT govern who may
dial a discovered candidate. Dial permission is reachability-scoped
(design §5.4 refined): either side may dial a peer's PUBLIC or LAN
candidate regardless of pubkey order; only RELAY-pipe establishment
is reserved to the lower-key initiator (a paid resource with exactly
one opener). Double-win safety on simultaneous direct dials is owned
by handshake-time single-session arbitration, never by dial-time
self-restraint. When neither side publishes direct candidates
(double-NAT), the lower-key side initiates the relay path.

### 6.5.1 Candidate hygiene (normative address rules)

The dialer classifies each candidate's address by class, structurally,
never by an ad-hoc vendor denylist:

- **`public`** — accept ONLY global unicast. A dialer MUST reject any
  address in the IANA Special-Purpose Address Registry, which subsumes
  every cloud-metadata endpoint (169.254.169.254 ⊂ link-local,
  100.100.100.200 ⊂ 100.64.0.0/10, 192.0.0.192 ⊂ 192.0.0.0/24,
  fd00:ec2::254 ⊂ fc00::/7) without naming any vendor. The registry is
  the rule; the lists below are the blocks callosum rejects today, and
  they are updated when the registry changes. Rejected IPv4:
  `0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
  172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.31.196.0/24,
  192.52.193.0/24, 192.88.99.0/24, 192.168.0.0/16, 192.175.48.0/24,
  198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4,
  240.0.0.0/4` (the last also covers the limited broadcast address
  255.255.255.255). Rejected IPv6: `::/128, ::1/128, ::ffff:0:0/96,
  64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 100:0:0:1::/64, 2001::/23,
  2001:db8::/32, 2002::/16, 2620:4f:8000::/48, 3fff::/20, 5f00::/16,
  fc00::/7, fe80::/10, ff00::/8`.
- **`lan`** — accept only RFC1918/ULA (`10.0.0.0/8, 172.16.0.0/12,
  192.168.0.0/16, fc00::/7`) that is ALSO within the dialer's own
  observed private subnets (any private IPv4 subnet or ULA prefix on its
  current interface table); loopback/link-local/multicast are rejected
  even here. IPv4 network and broadcast addresses in those subnets are
  not dialable; /31 point-to-point and /32 host routes have neither.
  The computer uses only this observed-subnet rule, not the optional
  routed-private extension below.
- **Tailnet CGNAT (`lan` only).** The rendezvous accepts a `lan`
  candidate in `100.64.0.0/10` and refuses one in `public_candidates`.
  Callosum publishes such an address only from an interface that also
  carries the Tailscale unique local address (ULA) prefix `fd7a:115c:a1e0::/48`, so it names a
  tailnet address rather than a carrier's NAT pool. It is not RFC1918,
  so a dialer that applies only the own-subnet rule above, callosum's
  included, never dials it; it serves dialers that know they share the
  tailnet. Each such address takes one of the device's `lan` slots.
- **Unverified peer:** the `lan` class is not dialed at all — public +
  relay only. This is the SSRF/port-scan closure (design [#9]): a
  malicious sibling cannot make the dialer probe internal addresses.
- **Routed-private extension (optional, dialer-side).** A home can route
  between two private subnets: the phone on 192.168.1.x and the computer on
  192.168.3.x, for example. The own-subnet rule above then refuses a
  `lan` candidate that is in fact reachable. A dialer MAY try such a
  candidate under all of these conditions, and otherwise MUST NOT:
  1. The peer is verified. The unverified rule above stays absolute.
  2. The candidate is an RFC1918/ULA address from that peer's own
     self-reported `lan` rows. The address rejections above still apply.
  3. A TCP connect that answers proves nothing: carrier middleboxes
     answer for private addresses that don't exist. The address becomes
     usable on that network path only after a completed Noise IK
     handshake under the peer's pinned static key.
  4. A failed handshake excludes the address on that path for at least
     5 minutes.
  5. The attempt never suppresses the `public` rung, and delays it by at
     most the `lan` rung's connect budget. Its handshake is charged to the
     same handshake pacer as any other direct dial. The
     dialer probes the candidates within one connect deadline and dials
     at most one per attempt, so publishing many addresses costs probes,
     not handshakes.

  Serving devices are not asked to filter their `lan` rows for this: a
  container or VM bridge can be a peer's only link, so publishing every
  interface is correct, and the dialer's own-subnet rule plus these
  conditions decide what is worth dialing. A serving device MUST NOT
  publish an IPv4 network or broadcast address (for prefixes /30 and
  shorter) as a candidate, since no peer can dial one.
### 6.5.2 Serving vs dial-only devices (normative)

**A device that accepts inbound peer sessions MUST publish at least one
candidate. A device that publishes zero candidates is dial-only, BY CONTRACT.**

This is stated so consumers may depend on it. Without it, "zero candidates"
is merely an observation that has so far coincided with dial-only devices --
absence-shaped evidence, which is indistinguishable from an enumeration failure,
a refused candidate update, or a serving device that has not yet published. Each
of those has occurred in production on this fleet.

So the contract binds BOTH directions, and the second half is the load-bearing
one:

- A serving device publishes candidates. If it cannot enumerate any, that is a
  fault it MUST surface on its health surface rather than resolve by publishing
  nothing -- silently becoming indistinguishable from a phone is the failure this
  clause exists to prevent.
- A dial-only device publishes none, and this is not a degraded state. A phone
  behind carrier NAT has no dialable endpoint to offer and is not expected to
  acquire one.

**Consumers use `fed-serve` in `capabilities` (§5.2) to identify devices
advertising acceptance of paired fed-wire dials, and MUST NOT infer that from
`platform` or `name`.** Candidate presence describes available routes, not
an advertised listener capability. An absent capabilities field advertises
no such capability; it is not an admission or trust failure.

### 6.6 `relay_open` → `relay_grant`

`{type:"relay_open", seq, to:"<pubkey>", nonce:"<16B hex>"}` —
rate-limited like connect_request; the DO enforces sender initiator
authority (same rule), target enrolled + not tombstoned + online
(offline → `target_offline`; relay pipes need both sides live). The DO
**initializes the RelayDO pipe record first** (§7.5), then delivers a
grant to each side:

```jsonc
{
  "type": "relay_grant",
  "server_seq": "…",
  "of_seq": "…",                        // OPENER's copy only (A-C8): echoes relay_open.seq
  "pipe_id": "<ULID>",
  "relay_url": "wss://…/v1/pipe/<pipe_id>",
  "pipe_token": "<base64url, §7.1>",
  "side": "a" | "b",
  "peer": "<other pubkey>",
  "issued_at_ms": "…",
  "expires_at_ms": "…"                  // issued + 60s (redemption TTL)
}
```
The target's copy omits `of_seq` (unsolicited — A-C8).

**Target redemption while connected.** A target redeems unsolicited grants
regardless of its own session health: the opener may already have lost or
abandoned the old connection while the target still sees it as healthy.
Redemption runs independently of the peer's manager serve path, so a missing
`relay_ready` cannot delay accepted TCP hellos, further grants, controls, or
activation. A completed relay leg competes with any live leg under the ordinary
carrier-independent duplicate-session arbitration (§10); the loser receives
`fed_duplicate_session`. Session health is not a grant-refusal predicate.
Callosum permits at most two pending grant redemptions per peer, with one
in-flight redemption per pipe. Excess or duplicate grants are refused with a
logged reason rather than queued. Removal, revocation and shutdown cancel
pending redemptions; dormancy retains its original hard reconnect deadline.

The authenticated leg's fed-wire hello also runs outside the manager, for
accepted TCP connections, relay completions and outbound dials alike. Callosum
allows four concurrent hello preparations per peer across all carriers and
sources; an excess leg is logged and closed rather than queued. The listener's
separate half-open limit bounds Noise handshakes, not these authenticated legs.
Hello deadlines and bounded refusal writes still apply. Completed hellos return
to the manager for admission and arbitration, with admission and durable
tombstones rechecked because authority may have changed during the exchange.
Removal, revocation, shutdown and dormant partition cancel pending preparations;
the dormant reconnect deadline is not extended by a slow hello.

A replayed `relay_open` (same nonce within retention) →
`duplicate_rejected`. Grants are single-redemption (§7.2).

**Grant correlation (amendment A-C8).** The grant delivered to the
OPENER echoes `of_seq` = the `relay_open.seq` it answers (same pattern
as `refusal.of_seq`), so a client with multiple outstanding opens
correlates exactly and a stale grant (for an open the client has
abandoned) is discarded instead of completing the wrong slot. The grant
delivered to the TARGET side carries NO `of_seq` (it answers no message
from that device; the target treats it as unsolicited, as today).

## 7. Relay

### 7.1 Pipe token (normative binary layout — Oracle 3)

```
body  = 0x01                               // layout version
      ‖ pipe_id_ulid26 (26 ASCII bytes)
      ‖ side_u8 (0x00 = a, 0x01 = b)
      ‖ device_x25519_pubkey (32 bytes)
      ‖ token_version_u64be
      ‖ exp_ms_u64be
      ‖ nonce (16 bytes)
mac   = HMAC-SHA256( relay_key, "rdv-v1 pipe-token" ‖ body )
token = base64url( body ‖ mac )
```

All fields fixed-width — no concat ambiguity. `relay_key` is a Worker
secret shared by AccountDO and RelayDO. Golden vectors (valid,
wrong-device, wrong-side, expired, bad-MAC, truncated, version-byte
unknown) are committed for both TS and Rust suites.

### 7.2 Upgrade and redemption

`GET /v1/pipe/<pipe_id>` WS upgrade with the token. Post-upgrade the
RelayDO issues its challenge (§2.4, purpose `relay`) as the first WS
message; the device answers with the dual PoP over the `relay` context
(§2.3). Then:

- **PoP deadline 5 s** (Oracle 9): no valid PoP within it → close
  `4003`, slot NOT consumed. Pending (pre-PoP) sockets are
  non-exclusive — they never block redemption by the legitimate
  device; when one socket completes PoP for `(pipe_id, side)`, all
  other pending sockets for that side close `4004`. Per-account
  pending cap: 8 sockets across pipes; per-IP cap 16 (over-cap →
  close before challenge).
- Token expiry is re-checked at PoP success (a token valid at upgrade
  but expired by PoP → `4003`).
- Atomic check-and-consume per side inside the DO (single-threaded —
  no TOCTOU, design [C#1]). Second redemption of a consumed side →
  `4004 consumed`. Wrong device/side/bad MAC → `4003`.
- Both sides redeemed → ready barrier → live: the RelayDO emits a plain
  `{type:"relay_ready"}` message to both authenticated sockets,
  then marks the pipe live; each device MUST wait for `relay_ready` before
  sending the first fed-wire/Noise binary frame. `relay_ready` is only an
  untrusted timing signal: the Noise IK handshake remains the sole peer
  authenticity gate, so an early or lying relay can only make Noise fail
  closed, not forge peer identity. Live mode is verbatim binary bridging,
  16 MiB max message (`4009` both ways on violation).
  **Flow control (amendment A-B6).** The relay provides NO transport-level
  flow control: Cloudflare's server-side WebSocket API (hibernatable and
  non-hibernatable alike) exposes no backpressure signal — no
  bufferedAmount, no flush promise, no pressure exception — and workerd's
  internal outgoing queue is unbounded with no documented cap (capability
  determination 2026-07-16, workerd web-socket.c++ send/pump paths). The
  former "slow reader throttles writer" wording promised semantics the
  platform cannot deliver and is WITHDRAWN. In its place a MANDATORY
  hard bound: a LIFETIME PER-PIPE DIRECTIONAL BYTE BUDGET — every byte
  forwarded into a socket's outgoing queue is charged against its
  direction's budget at send (the existing metering counters), checked
  BEFORE forwarding each message; the charge is NEVER credited back or
  reset for the life of the pipe (workerd exposes no drain signal, so
  "the reader consumed it" is unobservable — any windowed or resetting
  scheme readmits unbounded queueing to a non-reader who stays under
  the per-window allowance). Exceeding the budget closes BOTH ends
  `4010 pressure`. (The end-point keepalive/staleness argument does NOT
  bound this: fed-wire staleness resets on ANY authenticated inbound
  frame, and a peer can keepalive forever while reading nothing — the
  two directions are independent. The 16 MiB cap bounds one message,
  not the aggregate.) The consequence is explicit and ACCEPTED: a
  healthy long-lived high-throughput pipe eventually exhausts its
  budget and receives 4010 — that is capacity policy (relay bytes are
  a paid resource; both ends reconnect with a fresh relay_open, and
  clients classify 4010 as partition, so recovery is the normal
  reconnect path). The budget VALUE is B7 capacity policy (conservative
  default on the order of hundreds of MiB per direction); the bound's
  existence, its no-reset lifetime accounting, and the 4010 close are
  NORMATIVE. Supporting invariants:
  the 16 MiB single-message cap (`4009`), the 10-minute idle teardown
  (§7.3), and per-pipe DO isolation (each pipe is its own RelayDO
  instance — a NAMESPACE isolation for state and grants; NOT claimed as
  a memory-failure boundary). Clients treat `4010` as a
  partition-equivalent close (not dormancy, not a protocol violation).

### 7.3 Pipe lifecycle

- **Redeem-once grant:** each side's `pipe_token` is consumed when that
  side successfully redeems the relay grant. Grant expiry only limits
  redemption; it does not govern an already-live pipe, and there is no
  refresh or extend operation for a live pipe. Reconnect after teardown
  means `relay_open` creates a fresh pipe_id and fresh grants.
- **Idle teardown:** no binary message for `relay_idle_timeout` → close
  BOTH ends `4000 idle`. The timeout is fixed **10 minutes** in v1
  (the design's `max(10× keepalive, 5 min)` requires cadence knowledge
  the relay cannot infer from ciphertext — 10 min = 10× the MAXIMUM
  fed-wire keepalive_interval_ms of 60 s, so it holds for every legal
  cadence incl. the 15 s default, and ≥ the 5 min floor;
  slice-G1 measurement may tune it UPWARD, the constant lives here.
  Do not lower it below the design formula's envelope: an idle timeout
  under 10× the keepalive cadence would tear down pipes that fed-wire
  still considers live, turning healthy sessions dormant).
  Implemented via the DO alarm API (one alarm per pipe, re-armed on
  traffic — hibernation-compatible). The fed-module treats `4000` as
  **dormant, not partition** (design [C#3]; fed-module slice F2).
- Other closes: `4005 peer_closed` (fed-wire partition
  classification), `4001 revoked`, `4008 violation`, `4009 cap`,
  `4010 pressure` (A-B6 byte budget; partition classification).
- After ANY teardown the pipe_id is retired (`4004` on future
  redemption). Reconnect = fresh `relay_open` → new pipe_id + grants.

### 7.4 Metering (recorded from v1, enforcement out of gate)

Per pipe the RelayDO records `{account_id, pipe_id, devices, opened_ms,
closed_ms, warm_ms, bytes_a_to_b, bytes_b_to_a, close_code}` to its
SQLite. Billing aggregation is outside the phase gate; the counters
exist so later billing needs no wire or DO change.

### 7.5 AccountDO ↔ RelayDO (Oracle 10, 11)

- **Addressing:** one RelayDO instance per pipe:
  `RelayDO.idFromName(pipe_id)`. Before issuing grants (§6.6) the
  AccountDO initializes the pipe record via RPC
  `init_pipe {pipe_id, sides: [{device_pubkey, token_version}, …],
  account_id, idle_timeout_ms}` — the RelayDO refuses upgrades for
  uninitialized pipe_ids (`4004`), so grants cannot outrun state.
- **Revocation is push, not poll** (heartbeat polling is
  hibernation-incompatible: pings don't wake a DO): the AccountDO
  keeps `device_pubkey → live pipe_ids` and on revoke/tombstone RPCs
  `revoke_device {device_pubkey, token_version}` to each RelayDO;
  pipes close `4001` within 5 s. Safety net: each RelayDO re-validates
  both sides' token_version against the AccountDO once per **30-min
  alarm** while a pipe is live (coarse backstop for a lost RPC, not
  the primary mechanism).

## 8. Authority, rate limits, refusals

### 8.1 Refusals

`{type:"refusal", of_type, of_seq, code, message, retry_after_ms?}`
(plain, unsigned — carries no account state). Codes: `rate_limited`,
`target_unknown`, `target_tombstoned`, `target_offline`,
`not_initiator`, `duplicate_rejected`, `enroll_conflict`,
`enroll_limit`, `bad_request`, `internal`.

A `candidate_update` is refused only with `bad_request`: the same
advertisement would be refused again, so the client ends the control
session and reconnects, and repeated refusals reach its health surface.
Should a server answer one with `rate_limited` or `internal`, the client
keeps the session and resends its current advertisement after
`retry_after_ms`.

### 8.2 Authority table (R6 made executable — Oracle 8)

| message | sender authority the DO enforces |
|---|---|
| `candidate_update` | own row only (implicit — no target field) |
| `connect_request` | sender is the lower pubkey of (sender, to); target enrolled, not tombstoned |
| `connect_accept` | an unexpired offer with this `offer_nonce` was issued TO this proven sender |
| `relay_open` | same as connect_request + target online |
| `tombstone_ack` | acking device = proven sender; (pubkey, generation) in its backlog |
| `device_joined_ack` | acking device = proven sender; mutates ONLY delivery rows keyed (proven recipient, join_event_id); unknown/already-acked id = recipient-scoped no-op + fresh success receipt (A-C5) |
| `hello` proofs | §2.3 hello context; token names the proven device |

Everything else from a device is `bad_request`/`4008`.

## 9. Close codes (control + relay WS)

| code | meaning |
|---|---|
| 4000 | idle teardown (relay; dormant, not partition) |
| 4001 | token revoked / version stale |
| 4002 | superseded by a newer session (control) |
| 4003 | auth/PoP failure (incl. PoP deadline, token expiry at PoP) |
| 4004 | grant side consumed / pipe retired / uninitialized pipe |
| 4005 | peer side closed (relay) |
| 4008 | protocol violation (seq replay, authority violation, schema) |
| 4009 | frame cap exceeded |
| 4010 | pressure (relay capacity policy; partition-equivalent — A-B6) |
| 426 (HTTP) | no common subprotocol version |

## 10. fed-wire r5 companion changes (land with fed-module slice F1)

**`connection_attempt_id` is OPTIONAL AND LOAD-BEARING, which is the opposite
of the cursor-inert placeholder in §5.5 and must not be confused with it.**
Audited at source: it is minted only on the outbound TCP dial path and left
absent on inbound and relay-redemption paths, so absence is the NORMAL case for
a peer that did not dial. `choose_session_winner` reads it as the primary
tiebreak and falls through to pubkey order when either side lacks it, and no
consumer treats absence as an error.

So the two optional fields need opposite treatment: this one MUST keep being
emitted where it is minted (dropping it silently degrades arbitration to pubkey
order, which is correct but coarser), and MUST NOT be required, because the
majority of sessions legitimately carry no value. **Optional-and-meaningless
and optional-and-load-bearing look identical in a schema; only the consumer
tells them apart.**

1. `hello` gains optional `connection_attempt_id` (16B hex, minted per
   dial attempt). **Precedence order for session arbitration (Oracle
   13), replacing any wall-clock or "newer" notion:** (1) rekey
   replacement per fed-wire §3.5 always wins; (2) for two live
   non-rekey sessions to the same peer static where both carried
   attempt-ids, both sides keep the session whose attempt-id is
   **lexicographically lower** (deterministic, carrier-independent,
   computed identically on both ends) and close the other with `bye
   {code:"fed_duplicate_session"}` BEFORE any re-HELLO/re-export
   effects; (3) absent attempt-ids, fed-wire §2.1's lower-initiator
   rule applies unchanged. A joiner MUST NOT emit re-HELLO/re-export
   side effects for a session it will close under this rule.
2. New outer-carrier section: fed records over WS binary messages,
   framing invariant normative — exactly one fed record per WS message,
   `ws_message_len == 4 + length_prefix_value`, any mismatch (zero
   records, concatenation, prefix disagreement, cross-message split) →
   typed framing-error close. The length prefix is retained as a
   consistency check, not a length source.
3. §12 close vocabulary: carrier-level close classification (dormant vs
   partition) is defined by rdv-wire §7.3 when the carrier is a relay
   pipe.

## 11. Threat model (per surface)

| Surface | Attacker capability | Blocked by |
|---|---|---|
| enroll | stolen JWT, no device keys | dual PoP over the enroll context (§2.3) |
| enroll | stolen JWT + attacker's own keys | VISIBLE rogue device (signed `device_joined`, un-dismissible); ceremony gates routability (R1) |
| enroll | proof splicing across accounts/challenges/surfaces | context binding: domain + account_id + challenge_id inside both proofs (§2.3) |
| enroll race | concurrent double-enroll | DO-atomic upsert (§3.2) |
| token file theft | replay token | PoP at every use (R4) — inert |
| control WS | seq replay, authority spoofing | §4 seq + §8.2 authority table, close 4008 |
| registry | candidate poisoning (own row only) | server-stamped public, LAN syntax validation, coalescing, R5 |
| offers | fake/stale/replayed | signed offers, nonce single-use, server-enforced expiry at delivery AND accept |
| offers | spam to unverified | pairing window + rate limits |
| relay | token theft/replay/splice | fixed binary layout + per-side single-use + PoP-before-consume with 5s deadline + pending caps |
| relay | revoked device keeps pipe | revoke push RPC ≤5s + 30-min alarm backstop (§7.5) |
| relay | plaintext exposure | never present (R2) |
| cloud compromise | metadata, DoS, rogue offers, wrong addresses, forced discovery-lockout | R1/R2; §2.2 lockout (no silent re-pair); ceremony hard-locked |
| dev deployment | open enrollment | R7 fail-closed |

## 12. Account reset (v1)

Operator-initiated (DO admin endpoint behind Cloudflare Access):
tombstone every device, clear the registry, mint a fresh account
signing key + key_id. Devices hit §2.2 `account_key_mismatch` lockout
by construction and re-enter only via fresh login + explicit local
reset + re-enrollment + re-pairing. Nothing auto-re-trusts.
[UPSTREAM: authenticated reset certificates are a CKCRED-scoped
upgrade; see §2.2.]

## 13. Delegated fed-module obligations (explicit split — Oracle 15)

| Obligation | Design ref | Owner |
|---|---|---|
| Candidate hygiene at dial (ranges, own-subnet, unverified⇒no-LAN) | §5.4 [#9] | slice C (policy) + D (enforcement) |
| Persisted candidates; rendezvous-down degradation; status surface | §5.5 [#14] | slice D (acceptance gate) |
| Pairing window; code-compare-locked gesture; join-event banners | §5.6 [C-Q4][#17] | slice D (ck callosum) |
| Tombstone local enforcement (persist/close/refuse/override-static) | §4.3 [C#7] | slice D |
| Dormant state machine (4000 ⇒ dormant, reaper suspension, grace) | §7.2 [C#3] | slice F2 (Oracle-gated design) |
| Reconnect-triggered reconciliation before new traffic; reachable-time ledger grace | §7.3 [C#4] | slice G2 (shares F2's Oracle pass) |
| WS carrier framing invariant | §6 [#11] | slice F1 |
| Single-session arbitration (attempt-id) | §5.4 [C#2] | slice D (dual-TCP) + F1 (TCP+WS) |

## 13a. Message schema reference (normative)

Field sets for every rdv-v1 message. All numerics are decimal strings
(§1.2). Every device→DO message carries `seq` (monotonic per WS
session, §4). POST-HELLO AccountDO→device control messages carry
`server_seq` (§4) inside the signed bytes for enveloped types;
pre-auth challenges, RelayDO messages (`relay_ready`, relay
challenges), and HTTP-response payloads are outside the server_seq
domain (§4 scope rule).

Shared **registry row**: `{x25519_pubkey_hex, ed25519_pubkey_hex, name,
platform, capabilities?:[<token>], candidates:[<candidate>], last_seen_ms, online,
reenrolled_after_tombstone}`. **Candidate**: `{kind, provenance,
addr?, generation, observed_at_ms, expires_at_ms}` — `provenance` is
mandatory on every kind (`"observed"|"self_reported"`); `addr` stays
absent for `kind:"relay"`.

Device→DO:

| message | fields |
|---|---|
| `hello` | `{type, seq:"1", challenge_id, ed25519_sig_hex, x25519_proof_hex}` |
| `relay_hello` (→RelayDO) | `{type, challenge_id, ed25519_sig_hex, x25519_proof_hex}` (no seq — post-PoP binary pipe) |
| `candidate_update` | `{type, seq, listen_port, lan_candidates:[{addr}], public_candidates:[{addr}]}` |
| `connect_request` | `{type, seq, to, offer_nonce}` |
| `connect_accept` | `{type, seq, offer_nonce, candidates:[<candidate>]}` (no `to`; offer resolved by (offer_nonce, proven sender)) |
| `relay_open` | `{type, seq, to, nonce}` |
| `tombstone_ack` | `{type, seq, x25519_pubkey_hex, generation}` |
| `device_joined_ack` | `{type, seq, join_event_id}` (A-C5) |

DO→device, plain (no envelope):

| message | fields |
|---|---|
| `hello_challenge` / relay challenge | `{type, challenge_id, nonce, server_eph_x25519_pubkey, expires_at_ms}` |
| `relay_grant` | `{type, server_seq, of_seq?, pipe_id, relay_url, pipe_token, side, peer, issued_at_ms, expires_at_ms}` (`of_seq` only on the opener's copy — A-C8) |
| `relay_ready` | `{type}` (RelayDO→pipe socket; OUTSIDE the control-WS seq domain — A-C2 removed the meaningless optional server_seq) |
| `refusal` | `{type, server_seq, of_type, of_seq, code, message, retry_after_ms?}` |

DO→device, signed (envelope `{type:"signed", key_id, payload, sig_hex}`;
`server_seq` inside the signed `payload`):

| payload type | fields |
|---|---|
| `registry_snapshot` | `{type, server_seq, devices:[<row>]}` |
| `registry_delta` | `{type, server_seq, device:<row>, change:"added"|"removed"|"updated"|"online"|"offline"}` |
| `connect_offer` | `{type, server_seq, from, candidates:[<candidate>], offer_nonce, snapshot_hash, issued_at_ms, expires_at_ms}` |
| `connect_accepted` | `{type, server_seq, from, candidates:[<candidate>], offer_nonce, issued_at_ms}` |
| `device_joined` | `{type, server_seq, join_event_id, device:<row>, issued_at_ms}` (A-C5) |
| `tombstone` | `{type, server_seq, x25519_pubkey_hex, enrollment_id, generation, supersession_generation?, issued_at_ms}` |
| `device_joined_receipt` | `{type, server_seq, join_event_id}` (A-C5; fresh dispatch per valid ack, never cached bytes) |
| `resync_required` | `{type, server_seq}` |

**Lineage fields travel together.** `supersession_generation` is optional
on a `<row>` and on a `tombstone`: a canonical decimal string holding a
u64, the strict-total lineage watermark (`row_generation +
tombstone_generation`; design: `.cortexkit/internal-docs/designs/t1-tombstone-supersession.md`).
It is distinct from a tombstone's `generation`, which counts revocations
only. A `<row>` carries `supersession_generation` and a non-empty
`enrollment_id` together or neither; a row with only one of the two is
refused. A `tombstone` that carries `supersession_generation` must carry a
non-empty `enrollment_id`. A tombstone WITHOUT `supersession_generation`
is permanent: no later enrollment supersedes it. An older worker emits
that form.

## 14. Conformance checklist (v1)

Canonicalization: golden valid/reject vectors pass in BOTH TS and Rust
(reordered keys, duplicate keys, number literals in signed payloads,
non-NFC strings, gratuitous escapes, uppercase hex escapes).
Enrollment: dual-PoP forgery (each half alone) rejected; spliced
proofs (wrong domain/account/challenge context) rejected; challenge
single-use (success AND failure consume); expired challenge rejected;
challenge row loss fails closed; double-enroll race → one winner;
rotation without old-key sig rejected; tombstoned re-enroll flagged.
Control WS: hello PoP forgery/splice rejected; token-version staleness
→ 4001; seq replay → 4008; per-session seq reset does not admit
cross-session replay (new session = new hello challenge); superseded →
4002; backlog delivered post-offline; 90-day overflow → resync_required
semantics; subprotocol mismatch → HTTP 426.
Amendment batch (A-C2/A-C5/A-C8/A-B6): per-recipient server_seq
contiguity across mixed targeted+broadcast traffic (device B's offer
does not advance device A's stream); false-gap regression test (the old
account-global numbering MUST fail this vector); FIRST-frame-is-snapshot
session barrier holds under concurrent live traffic; gap frame verified
then quarantined (no action on it or subsequent non-snapshots) with the
VERIFIED-SNAPSHOT EXCEPTION ending quarantine without reconnect; PLAIN
frame at a gap quarantined by sequence alone; regression /
exact-duplicate dropped + counted; DIFFERENT bytes at a seen n → drop +
close (signing-authority violation); invalid signature never advances
the cursor; dispatcher crash vectors at EACH state-machine step
(post-reserve, post-materialize, post-send-pre-retire) yield exact
duplicate n or clean retry — never a gap, never different bytes under
one n; duplicate n then valid n+1 accepted; n+1 never dispatched while
n pending; high-water advances at reservation; a SAME-GENERATION crash
resumes the durable head — exact duplicate n, numbers burn ONLY at
generation rollover; SESSION ROLLOVER: old-generation heads at
each state (unsigned intent / materialized / sent-unretired) during
supersession are fenced — burned numbers; of_seq + signaling + receipt
intents dropped; backlog-sourced intents rematerialized from source
state with fresh numbers after the new barrier (a sent-unretired head
rematerialized = at-least-once delivery with fresh numbers, explicitly
legal); crash BETWEEN generation bump and rematerialization re-runs the
source scan idempotently (dedup key recipient+generation+source-kind+
source-id); a stale signing completion (old-generation CAS landing
after supersession) cannot dispatch; no-op receipt at rollover
recovered by client re-ack (receipts never rematerialize);
EVICTED-JOIN EVIDENCE: a demoted join rematerializes as the ORIGINAL
device_joined (original join_event_id, fresh server_seq) after every
barrier, stays ackable, survives the joined device's revocation AND a
same-pubkey re-enrollment (distinct join_event_ids), and counts
against enrollment admission (enroll/revoke cycling cannot mint
unbounded obligations); enrollment HTTP snapshot
is cursor-inert; backlog re-dispatch AFTER snapshot carries fresh
contiguous numbers; LOST-RECEIPT recovery: ack receipt lost, snapshot
resets cursor, duplicate logical ack yields a FRESH receipt at the
next server_seq (a cached-bytes replay MUST fail this vector); no-op
acks (unknown id, already-acked id) each yield fresh same-shaped
receipts; same-transport-frame seq replay still 4008; cross-recipient
ack cannot mutate another recipient's delivery row (no-op + success
receipt, no existence leak); backlog saturation LADDER: enroll rejected
typed (429 backlog_capacity) at protected-capacity exhaustion;
tombstone admitted via demotion of oldest unacked JOINS to evidence
rows (the notice obligation survives; a demoted-then-acked
join_event_id deletes the evidence row); tombstone-only saturation
admits via oldest-unacked-TOMBSTONE eviction; ONLY the
unacked-TOMBSTONE arm stamps the evicted recipient's durable resync
marker (next hello → authoritative snapshot; absence = tombstoned-
equivalent); a rematerialized historical device_joined never
overwrites registry truth (neither resurrects a revoked device nor
clobbers a same-pubkey re-enrollment's current row — vector: replay
after revoke + after re-enroll, registry state unchanged, notice
surfaced); ack keyed
by join_event_id distinguishes two enrollments of the same
fingerprint; two out-of-order opener grants correlate exactly by
of_seq; unknown/stale of_seq grant discarded; target grant carries no
of_seq and stays unsolicited; A-B6: a peer keepaliving-but-never-
reading hits the LIFETIME per-direction byte budget → both ends 4010
(the keepalive/staleness argument MUST fail to bound this vector); a
non-reader staying under any per-window rate still hits the lifetime
budget (a windowed/resetting scheme MUST fail this vector); client
classifies 4010 as partition, 4000 as dormant.
Signing: every enveloped type verifies; bad sig / wrong key_id →
dropped + lockout semantics (no action, loud surface, no auto-re-pair);
non-canonical payload rejected both languages.
Registry: device-supplied public overwritten; public-range LAN
candidate rejected; foreign-row write → 4008; coalescing window;
generation monotonic; sender learns own public candidate via its own
delta.
Signaling: initiator rule enforced server-side (higher-pubkey
connect_request → not_initiator); offer expiry at delivery AND accept;
queued offer purged at expiry (never in durable backlog); accept from
non-addressee rejected; accept-candidates-subset enforced; offer_nonce
single-use; connect_accepted signature verifies; rate limits typed.
Relay: token vectors (valid/wrong-device/wrong-side/expired/bad-MAC/
truncated/unknown-version); PoP deadline closes 4003 without consuming;
pending socket never blocks legitimate redemption; PoP success closes
other pending sockets; uninitialized pipe_id → 4004; both-sides
bridging byte-exact; 16 MiB cap → 4009; NO transport backpressure
promise (A-B6) — a 4010 pressure close is handled as partition;
idle → 4000 + pipe retired + alarm-driven (hibernation-compatible);
revoke push closes ≤5s; 30-min backstop catches a dropped RPC;
metering row on every close.
fed-wire r5: arbitration precedence (rekey > lower-attempt-id >
lower-initiator) table-tested; attempt-id double-win → exactly one
session, zero GOODBYEs on survivor; WS framing negative vectors close
typed.
