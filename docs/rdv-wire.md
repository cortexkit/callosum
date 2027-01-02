# rdv-wire: the CortexKit rendezvous and relay protocol (v1)

This document specifies rdv-wire, the protocol between a device and the
rendezvous service that CortexKit hosts at rdv.cortexkit.io. It covers device
enrollment, the control WebSocket that carries the account registry and
signaling, and the relay pipe. Callosum (the `ck-callosum` binary) implements
the device side. The protocol is in use: changes arrive as additions that older
readers can ignore or as capability-gated features (§1.2, §5.2), and breaking
changes get a new subprotocol version (see Versioning below). The key words
MUST, SHOULD and MAY are used as described in RFC 2119.

## Conventions

- The device-to-device protocol is [fed-wire](fed-wire.md). rdv-wire never
  carries fed-wire frames except as opaque relay ciphertext.
- The rendezvous service runs on Cloudflare Workers. "The Worker" is its HTTP
  front end. "AccountDO" is the per-account Durable Object and "RelayDO" the
  per-pipe Durable Object. "DO" means the AccountDO unless qualified.
- "Device static" means the X25519 Noise static keypair (fed-wire §4).
- All security-relevant timestamps are **server wall-clock time in
  milliseconds since the epoch**. Devices never make expiry or trust decisions
  on their local wall clock.

## Versioning

This document is versioned independently of fed-wire. The control-WS
subprotocol string is `rdv-v1`, and breaking changes change it.
**Negotiation:** the WS upgrade MUST select exactly one subprotocol that the
client offered. If the server supports none of them, it rejects the upgrade
with HTTP 426; it never accepts the socket and speaks a different version. It
checks this before the device token. The body names the versions that it speaks,
at least one:

```json
{"error":"upgrade_required","supported_versions":["rdv-v1"]}
```

HTTP endpoints are versioned by path (`/v1/…`) and remain stable while
supported. When a route or a request format is retired, the old one answers
HTTP 426 with `{"error":"client_too_old"}`. No route does so today.

A client takes the status 426 alone to mean that it is too old itself. It MAY
say that the service is the older side if every version in `supported_versions`
is older than its own. On an HTTP endpoint it doesn't repeat the request. It
keeps everything it has stored and signs nobody out, and it tells the person to
update. It MAY go on trying the control connection at its longest pause. The
relay (§7) offers and reads no subprotocol and never answers 426.

Appendix A lists the revisions of this document.

---

## 1. Invariants

- **R1: discovery is not trust.** Nothing delivered over rdv-wire ever makes a
  peer routable. Verification state is authored only locally. Registry
  entries, offers and candidates arrive as `verified:false`, and callosum MUST
  ignore any `verified:true` arriving from any cloud path.
- **R2: the cloud holds no key material that matters.** The cloud never sees a
  device private key (X25519 or Ed25519), a Noise session key, or a fed-wire
  frame's plaintext. Compromise of every Worker and DO yields metadata, denial
  of service and the ability to send rogue offers, but never decryption or
  routability.
- **R3: one device, one identity.** The X25519 static and its Ed25519
  companion are enrolled, stored and revoked as one device record. No cloud or
  device code path may treat "signed by the enrolled Ed25519 key" as enough
  evidence of device identity unless the record's X25519 static is the identity
  in play.
- **R4: proof of possession everywhere, bound to a transcript.** Every
  authenticated surface (enroll, control-WS hello, relay upgrade) requires a
  fresh server-issued challenge, answered with device key material over a
  **purpose-tagged context** (§2.3) that binds the account, the challenge and
  the surface. Tokens name a device; they never authenticate one, so a stolen
  device token is inert. The narrow HTTP enrollment-status exception in §3.6
  accepts only an enrollment bearer for a read. Collect, refresh and withdrawal
  still require the target-key possession signature defined in §3.6.
- **R5: state is asserted by the server and signed on the way out.** Account
  state (registry, tombstones, offers, accepts) is asserted only by the DO, and
  every DO→device message that asserts it is signed by the account signing key
  (§5). Devices verify before acting. An unsigned or badly signed assertion is
  dropped and counted, never acted on.
- **R6: identity comes from the proven session, never the message, and
  authority is checked per message type.** After hello, the DO attributes every
  WS message to the device proven at hello, and checks the sender's authority
  for each message against the §8.2 table. A message field claiming a
  different sender, or a message the sender lacks authority for, is a protocol
  violation (close `4008`).
- **R7: deployment fails closed.** A production rendezvous build contains no
  fake verifier and no bypass. Dev deployments gate enrollment on a pre-shared
  operator secret checked before any DO write, by construction rather than by
  configuration.

### 1.2 Strict JSON + canonical form

All rdv-wire JSON (HTTP bodies, WS text messages, signed payloads) follows
these rules:

- UTF-8, no BOM. A duplicate key anywhere rejects the whole message.
- Only the four ASCII JSON whitespace characters (space U+0020, tab U+0009,
  line feed U+000A, and carriage return U+000D) are insignificant between tokens.
  Any other character used as whitespace outside a string, including U+00A0,
  U+2028 and U+FEFF (also as a leading byte-order mark), is a parse error.
- `__proto__` is an ordinary object key, preserved and sorted like every other
  key in the canonical form, never interpreted as an object's prototype.
- Unknown top-level fields are rejected in device→server messages. This
  prevents smuggling: the server is the receiver, and a device is not trusted.
  Server→device messages tolerate unknown fields for forward compatibility, and
  so does a signed payload. The signature is verified over the canonical
  re-serialization of the raw payload (§5.1), so an unknown field is already
  authenticated by the DO's key, and a receiver then ignores it. A device
  cannot be fed a field without that key, so refusing one would protect only
  against the signer, which is already trusted, while locking out every
  deployed client whenever the service adds a field.
- **Two signed shapes refuse unknown fields: `<row>` (a registry row,
  wherever it appears) and `tombstone`.** These carry the lineage and
  revocation state that decides admission (§13a, "Lineage fields travel
  together"), so an older client must never silently ignore a change to them.
  Changes to admission or revocation go through an explicit capability gate,
  with the service updated first. The `capabilities` routing-hint member
  (§5.2) requires readers to be deployed before the service emits it, because
  older row readers refuse the new field. It does not relax either shape's
  refusal of unknown fields or change admission semantics.
- **Producer rule for every other signed payload type:** a field added to an
  existing type MUST be one an older client can safely ignore, so that its
  absence means exactly what an older client does. Anything that changes
  admission, trust or revocation arrives as a new payload type, a new version,
  or a field of one of the two strict shapes above, never as an optional field
  an older client would drop.
- **Canonical form** (for signing and MAC only), chosen so that JavaScript and
  Rust can produce identical bytes:
  - Object keys are sorted byte-lexicographically at every depth, with no
    insignificant whitespace.
  - **No floating-point numbers anywhere in signed payloads.** Every numeric
    quantity (timestamps, seq, generation, expiry, counters) is a **decimal
    string** (`"1783419580000"`), which avoids any divergence between IEEE-754
    and arbitrary-precision numbers. A JSON number literal in a signed payload
    is rejected.
  - Strings MUST be valid UTF-8 in NFC. A signer MUST NOT emit non-NFC strings,
    and a verifier MUST reject payloads containing them. Both sides check for
    NFC rather than normalizing: the bytes on the wire are canonical, and
    non-NFC is invalid rather than re-normalized.
  - String escaping uses only the two mandatory escapes `\"` and `\\`, plus
    `\u00XX` for control characters U+0000–U+001F (lowercase hex). Every other
    character is emitted literally. A payload using any other escape
    (including `\/`, `\uXXXX` for printable characters, or uppercase hex) is
    rejected.
  - `true`, `false` and `null` are literal; arrays preserve order.
- Golden canonicalization vectors (valid and reject cases, including reordered
  keys, duplicate keys, number literals, non-NFC strings and gratuitous
  escapes) are committed once and consumed by both the TypeScript and the Rust
  test suites, so the two languages are checked against each other.

## 2. Identity material

### 2.1 Companion signing key

The device key file (fed-wire §4, §13) has an optional Ed25519 keypair:

```jsonc
{
  "private_key_hex": "…",              // X25519 private key
  "public_key_hex": "…",               // X25519 public key
  "ed25519_private_hex": "…"           // optional: the 32-byte Ed25519 seed
}
```

All three values are lowercase hex of 32 bytes. The Ed25519 public key is
derived from the seed and is not stored.

- Fingerprint, verify code, Noise and all fed-wire behaviour key on the
  X25519 static. The Ed25519 key exists only for rdv-wire signatures
  (enrollment, hello, relay-upgrade PoP).
- Loaders MUST accept files without the Ed25519 field, as written before the
  companion key existed. `ck callosum key upgrade <path>` generates the
  Ed25519 key and adds it in place with an atomic rewrite, leaving the X25519
  identity untouched. Enrollment and control-WS authentication require the
  companion key and MUST fail on such files with a distinct error that names
  the upgrade command; nothing else may fail for that reason.

### 2.2 Account signing key

The AccountDO mints one Ed25519 key per account at first enrollment. The public
half and a `key_id` (8 random bytes in hex, stable for the key's lifetime) are
delivered to every device in the enrollment response and in
`registry_snapshot`. Devices pin `(account_id → key_id, pubkey)` at
enrollment.

**At the first contact** the device has nothing to compare the key with, and HTTPS
alone isn't enough: on a computer that also accepts the certificates of a company
network or an antivirus program, that program can answer in the service's name. So
the service proves the key with a certificate, and a client that asks for one
refuses the enrollment without it (§3.3, "Account key certificate").

**v1 lifecycle:** the key cannot be rotated. The envelope has carried `key_id`
from the start, so rotation can ship later without a wire break.

**Unknown `key_id` (v1, fails locked).** A device that receives a signed
message whose `key_id` differs from its pin enters the `account_key_mismatch`
lockout:

- it drops the message;
- it stops acting on all cloud-delivered state for that account, while
  existing local peers, candidates and verification state keep working (R1
  cuts both ways);
- it surfaces the condition loudly;
- it leaves the lockout only through a fresh interactive login plus an
  explicit local reset of the pinned account key. Enrollment never resets the
  pin by itself. A device that is running connects again as soon as that login
  is saved, and compares the key with the new pin then.

A computer that was signed out because it was removed keeps the pin of that
account (§3.3). If it joins the same account
again and the key differs, the join is refused, and the person is told to ask for help:
the cloud makes an account's key once and never replaces it. If support finds that the
new key is right, `ck callosum join accept-new-key` accepts it, after the person verified
that it's them. Callosum has no command for a computer that is still signed in.

The cloud can therefore force a device offline from discovery, which was always
within its power as denial of service. It can never use a key swap to steer a
device into silently re-pairing against substituted records. A future revision
may add authenticated rotation, with a reset certificate in which the old
account authority signs the new key; v1 ships the lockout.

### 2.3 PoP contexts (transcript binding)

Every PoP surface signs and MACs a **purpose-tagged canonical context**,
never bare nonces. The two proofs of a dual PoP cover the same context bytes:

```
context_hash = SHA-256( canonical(context) )
ed25519_sig  = Ed25519-sign( device_ed25519_priv, context_hash )
x25519_proof = HMAC-SHA256(
    key = SHA-256( "rdv-v1 pop" ‖ X25519-DH(device_static_priv, server_eph_pub) ),
    msg = context_hash )
```

Contexts per surface (every field is a string except the `capabilities` array,
and every field is required unless marked optional):

- `enroll`: `{domain:"rdv-v1/enroll", account_id, challenge_id, nonce,
  server_eph_x25519_pubkey, x25519_pubkey_hex, ed25519_pubkey_hex,
  device_name, platform}`. It also contains `push_seal_pubkey_hex` **when and
  only when the device supplied one on the challenge**, and `capabilities`
  **when and only when the device supplied that member on the challenge**.
  `capabilities` is a member of this same context object, not a nested
  metadata object or a suffix outside the hash. Its value is the exact
  validated array (§5.2); canonical key sorting places it immediately after
  `account_id` and before `challenge_id`. An explicit `[]` is included in both
  proofs. When absent, the member is omitted entirely rather than defaulted
  into the context, so the transcript is byte-identical to an enrollment
  without it. Canonicalization is over the present keys sorted by UTF-8 byte
  order, and the key names are inside the hashed bytes, so optional members
  need no fixed position, and a name mismatch fails at the first enrollment
  rather than at first use. Two rules do not follow from the field list:
  1. **The server builds this context from the stored challenge, never from
     the completion request.** A client that sends the field to a server not
     yet storing it therefore produces a different context and is refused. That
     makes "the server accepts the field before clients bind it" a property of
     the structure rather than of procedure.
  2. **The client MUST bind the value it sent, never a value echoed back by
     the server**, and the challenge response deliberately does not echo it.
     If the client bound an echo, a server that substituted a key would have
     both sides binding the substituted value. The proof would verify, and the
     binding would authenticate the server's copy rather than the device's
     own, which is the substitution this context exists to prevent.
- `hello`: `{domain:"rdv-v1/hello", account_id, token_id,
  token_version, challenge_id, nonce, server_eph_x25519_pubkey,
  x25519_pubkey_hex}`
- `relay`: `{domain:"rdv-v1/relay", account_id, pipe_id, side,
  pipe_token_hash (SHA-256 hex of the full token bytes), challenge_id,
  nonce, server_eph_x25519_pubkey, x25519_pubkey_hex}`

A proof minted for one surface, account, challenge or pipe cannot be spliced
into another, because the domain tag, account_id and challenge_id are inside
both proofs. The DO reconstructs the expected context from its own challenge
row and the proven token or pipe state, never from context fields the device
supplies.

### 2.4 Challenge lifecycle (all surfaces)

Challenges are rows keyed `(purpose, account_id, challenge_id)` with
`{nonce, server_eph_priv, expires_at_ms, consumed}`:

- TTL: 60 s (enroll), 30 s (hello, relay). An expired challenge is rejected.
- **A challenge is consumed atomically on the first proof attempt, whether it
  succeeds or fails.** A second attempt against the same challenge is
  rejected.
- **One exception, `enroll`:** once both proofs were accepted, the server keeps
  the request. Exactly the same `enroll` request (same `challenge_id` and
  proofs) returns the enrollment's current reply, also after the challenge has
  expired, as long as the account JWT is valid. Any other request against that
  challenge is refused `auth_failed`. A client repeats a request whose reply
  was lost, or that got a 503 with a wait.
- Challenge rows live in DO storage. A row missing after a DO restart or
  hibernation fails closed, and the device requests a new challenge.
  `server_eph_priv` is deleted with the row.

## 3. Enrollment

### 3.1 Flow

```
POST /v1/device/enroll/challenge   (JWT)            → challenge
POST /v1/device/enroll             (JWT + proofs)   → device record + token
```

Both requests carry `CK-Device-Copy` when the computer has copy information.
The service refuses a superseded copy with `409 device_replaced` as described
in §3.3, before either step saves anything.

1. The `challenge` request carries `{account_jwt}` in a header and the body
   `{x25519_pubkey_hex, ed25519_pubkey_hex, device_name, platform}`.
   - New enrollment writers also send `signin_context`: the opaque, account-issued
     sign-in provenance assertion from a successful login, valid for five
     minutes. Readers accept its absence during rollout. Where it is enforced, a
     new enrollment with an absent or invalid provenance is refused
     `signin_context_required`. Clients never guess a sign-in method from a
     human JWT. Only the optional `push_seal_pubkey_hex` and `capabilities` may
     appear in addition.
   - The client MAY supply `capabilities`, with the format and limits of §5.2.
     The DO validates the list and stores it, and whether it was present, with
     the challenge, alongside `device_name` and `platform`. The DO includes
     these stored values in the context signed and MACed by the §2.3 proofs. A
     malformed list is refused with HTTP 400. When the list is absent, the
     proof transcript omits the member (§2.3) and the enrolled row advertises
     no capabilities.
   - `device_name` MUST be in NFC (§1.2), because it later stands in signed
     payloads; the service refuses another form. People type names in both forms,
     so a client composes a name before it signs or sends it, here, at
     `/v1/device/pair` and in a rename.
   - Each name stands once in an account. If another live device of the account
     has the name, compared in NFC and without regard to capitals, the device
     list stores the first free one of `<name>-2`, `<name>-3` and so on. If that
     has more than 64 UTF-8 bytes, the part before the number is shortened at a
     whole character. This goes for every way to join. The enrollment's proof, its
     approval and its receipt keep the name that the device gave; the signed
     list and `device_joined` carry the stored one. A removed device doesn't hold
     its name. Accounts that had the same name twice before this rule keep it, so a
     client that shows names must still cope with two equal ones.
   - A device that signs in again keeps the name that the list has, whatever it
     sends. A device that was removed counts as new.

   The Worker verifies the JWT through its account verifier (the CortexKit
   account service's JWKS in production; §1 R7 governs dev), resolves
   `account_id`, and forwards to that account's DO. The DO stores a challenge
   row (§2.4) that binds these pubkeys and this metadata, and responds:

```jsonc
{
  "challenge_id": "<ULID>",
  "nonce": "<32B hex>",
  "server_eph_x25519_pubkey": "<32B hex>",
  "expires_at_ms": "…"
}
```

2. The `enroll` request is `{challenge_id, ed25519_sig_hex,
   x25519_proof_hex}`, with both proofs over the `enroll` context of §2.3.
   The DO reconstructs the context from its challenge row, which holds the
   pubkeys and metadata bound at challenge time. A mismatch is impossible by
   construction, because the row is the authority. The DO verifies both proofs
   and rejects if either fails or the row is expired, consumed or missing.

### 3.2 Uniqueness, rotation, tombstone re-enrollment

- An X25519 key is live in one account at a time. Registering one that is live in
  another account, or waits for approval there, gives 409 `enrolled_elsewhere`, here
  and at `/v1/device/pair`. It comes only after the proof of possession, so it tells
  nobody about a key that isn't theirs. Clients keep their key when the person
  changes accounts, because pairings depend on it, so the device has to be taken
  off the first account before: from another device, or by itself (§3.6).
- Within an account, `(account_id, x25519_pubkey)` is unique, enforced by an atomic
  upsert-or-reject inside the DO. When one pubkey enrolls concurrently, one
  request wins and the loser gets `enroll_conflict`.
- Re-enrolling a live pubkey requires a **rotation proof**: the old Ed25519
  key signs the new enrollment's `context_hash` (field `rotation_sig_hex`). An
  invalid `rotation_sig_hex` gives `enroll_conflict`. If the field is absent,
  first check for a lost reply as below, then for a chosen copy.
- **Starting over after a lost reply.** A new challenge and valid proofs for the
  same two keys and the same `platform` return the device's latest enrollment
  instead of making another one:
  - *Not installed yet:* the pending reply with the same `enrollment_id`, code
    and times and a new `enrollment_token`; if it was approved in the meantime,
    the active reply. `device_name`, `capabilities` and `push_seal_pubkey_hex`
    may differ; the newest ones are installed, while the card keeps the name it
    was shown with. If the enrollment replaces a live device,
    the rotation proof is required again, including the chosen-copy rule below.
  - *Installed less than 24 hours ago:* the stored active reply, only if
    `push_seal_pubkey_hex` is the same, or, if the request has none,
    `device_name`, `platform` and `capabilities` are all the same; and only if
    the request has no `rotation_sig_hex` and the token in the reply is still
    the device's own. A client that lost a reply therefore uses the sealing key
    of that attempt again.
  - *Otherwise* a live key requires a rotation proof. After cancellation or
    removal, a new enrollment can start.
- **A chosen copy signing in again (§3.3).** If both device keys are unchanged,
  the verified `ed25519_sig_hex` already supplies the stored key's signature
  over `context_hash`. With no `rotation_sig_hex`, the service may accept it
  as the rotation proof if this feature is enabled for the account. Otherwise
  a live key still gives `409 enroll_conflict` after the lost-reply checks.
  The exception requires a valid `CK-Device-Copy` with positive `counts_since_ms`
  that passes the copy checks: no choice is stored, the choice is newer,
  or the same copy is signing in again. A smaller positive number from that
  same copy does not lower the stored number. An equal number
  from a different copy does not qualify. This rule also applies to a repeat
  while approval is pending. It neither grants approval nor changes the
  device keys. A fresh enrollment replaces the live token only at installation.
  Without a qualifying proof or a lost-reply match, return `enroll_conflict`
  unless the earlier copy check already refused the request.
- Re-enrolling a **tombstoned** pubkey is allowed and lands as first contact.
  Tombstone history is retained, and the new record carries
  `"reenrolled_after_tombstone": true`. Clients MUST surface this in the
  pairing UX ("previously removed device re-enrolling") and MUST NOT quietly
  re-trust the device, even though the verify code matches.

### 3.3 Enrollment response

```jsonc
{
  "status": "active",
  "enrollment_id": "<ULID>",
  "device_token": "<opaque>",           // two unpadded base64url parts joined by "."
  "token_expires_at_ms": "…",           // ≤ 90 days out
  "account_signing_key": {"key_id": "…", "ed25519_pubkey_hex": "…"},
  "registry_snapshot": { … §5.2, signed … }
}
```

The response is a success union, not an always-present device token. The other
HTTP 200 variant is exactly `{status:"pending",enrollment:EnrollmentView,
enrollment_token:"<opaque>",retry_after_s:5}` (§3.6). Readers continue to
accept an active response without `status` and `enrollment_id`. Until
27 December 2026 the service sent that form on accounts without approvals; since
then it always sends both. They MUST NOT interpret a pending response as an empty or
missing device credential. The signed HTTP snapshot is unchanged: its payload
has **no `server_seq`** and is not a control-socket cursor. Its envelope is
`{type:"signed",key_id,payload:{type:"registry_snapshot",devices:[RegistryRow]},sig_hex}`
without `alg`. RegistryRow remains closed and has no pending state.

#### Account key certificate

CortexKit's root key signs a public list of the keys that its services use. A key on
that list with the purpose `account-key` certifies account signing keys. The service
holds it apart from the accounts' own keys.

A client asks for the certificate with the header `CK-Account-Key: 1` on every request
that can answer with `account_signing_key`: `POST /v1/device/enroll` and the collect
requests of §3.6, for a computer pair as well. The active reply then carries one more member:

```jsonc
"account_key_certificate": {
  "document": "{\"account_id\":\"…\",\"format\":\"ck-account-key/v1\",\"key_id\":\"…\",\"public_key\":\"<64 lowercase hex>\"}",
  "key_id": "account-key-1",      // the certifying key's id on the list
  "signature": "<128 lowercase hex>"
}
```

- Without the header the member is absent, because clients before this section refuse
  a member that they don't know.
- An active reply without `status` (see above) carries it in the same way.
- If the service can't make the certificate, it answers 503
  `account_key_unavailable` with `Retry-After`, before it stores anything, and only to a
  request with the header. The client waits and tries again.
- `document` is RFC 8785 canonical JSON with exactly these four string members. Its
  `key_id` and `public_key` are the ones of `account_signing_key`.
- `signature` is Ed25519 over the UTF-8 bytes of `ck-account-key/v1`, one zero byte and
  the raw SHA-256 of the exact UTF-8 bytes of `document`.
- It has no date. The service signs it when it sends the reply and stores nothing.

A client that sent the header MUST check, in this order, before it stores anything of
the reply:

1. The member is there and has exactly these three members in these forms.
2. `key_id` names a key with the purpose `account-key` that is active on the client's
   verified list. A retired or withdrawn key doesn't count. If the id isn't there or
   isn't active, the client fetches the newest list from
   `https://rdv.cortexkit.io/.well-known/cortexkit-keys.json` once, and looks again. It
   never uses a list older than the one it has.
3. The signature is valid. Only then is `document` parsed.
4. `account_id` is the account of the sign-in and of the device token, and `key_id` and
   `public_key` equal `account_signing_key`.

If one of these fails, the client refuses the enrollment locally (`account_key_unproven`)
and keeps nothing of the reply: no token, no pin, no device list. It keeps the request
itself as after a lost reply, so the person can try again, for example from another
network. It MUST NOT repeat the request without the header.

A device that already keeps a key for this account compares it as before (§2.2) and
checks the certificate as well. Renewal carries no key and needs none.

A program for a test service carries the root of the test service. Test and production
roots, lists and certificates never mix.

Connected Devices sends the header and checks the certificate from 0.1.10 on, whenever its
service address is `rdv.cortexkit.io`. Its program has no root for any other service, so a
`control_url` of another host joins without the proof. It gets the list from the CortexKit
service of its computer (`trust.keys_get`, core 0.25.55 or newer), which brings a first list
along, and checks the root's signature itself.

Alfonso for the iPhone does the same since TestFlight build 562 (27 December 2026), and
Alfonso for Android from its first version on. Both carry the first list in the app.

A repair in which a person hands over the key by hand (`ck callosum login`) isn't a reply
of the service and carries no certificate.

**Device-token internals are owned by the server.** Server-side the token names
`{account_id, x25519_pubkey, token_id, token_version, expires_at_ms}`, and how
that is sealed or stored is an implementation choice. Pipe tokens are the
opposite: §7.1 is a normative wire contract. The daemon keeps the device token
in its configured credential store. In file compatibility mode only, the
credential is written with mode 0600 at the profile's `device_token_path`.
The renewal contract below lets the client decode the claims it needs for its
proof and schedule; decoding a token is not verification or authorization.

#### Device-token renewal (client behaviour)

A device token expires 90 days after it was issued. Renewal extends that
expiry without a user login: the device proves it still holds the Ed25519
signing key it enrolled with (the companion of its X25519 identity), and the
service extends the expiry recorded for that device. Renewal keeps the token ID,
version and enrollment unchanged, so open sockets and relay pipes stay
authorized through it. The client relies on these parts of the service's
renewal contract:

- `POST /v1/device/token/renew/challenge`, with an empty body and the device
  token as bearer (an expired token is accepted), returns `challenge_id`,
  `nonce` and `expires_at_ms`. Challenges live 300 seconds and are single-use.
- `POST /v1/device/token/renew`, with the same bearer, sends `challenge_id`
  and `ed25519_sig_hex`. The signature covers exactly these UTF-8 bytes, with
  the fixed literal service name rather than the configured control host:
  `cortexkit-device-renew|v1|rdv.cortexkit.io|<account_ulid>|<x25519_pubkey_hex>|<token_id>|<challenge_id>|<nonce>`.
  ULIDs, lowercase 64-character hex and the 43-character base64url nonce are
  validated before signing, so transcript fields cannot contain `|`.
- The success reply carries `device_token` and `token_expires_at_ms` as a
  **decimal string**; a JSON number is refused. The replacement token must keep
  the token ID and the account, device and version binding. Its expiry must be
  later than the current token's expiry; both are service times, and neither is
  compared with the device clock. Its body expiry must equal the reply expiry.
  On a mismatch the client keeps the existing credential.

**Schedule and retries.** One single-flight task checks at startup and every
six hours. It renews when 30 days or fewer remain, and immediately on expiry.
Local time is only a scheduling hint; the service accepts or refuses the proof.

- Retryable failures use exponential backoff from 30 seconds to one hour.
  `Retry-After` seconds take precedence, with `retry_after_s` as the fallback.
  The client caps a server delay at one hour, the service's own ceiling, so a
  larger value from a proxy cannot freeze renewal or credential-expired
  recovery.
- `challenge_expired` and `challenge_spent` (409, renew step) fetch a new
  challenge immediately, at most three challenges per attempt.
- `rate_limited` and `challenge_limit` (429) and `account_check_unavailable`
  (503) honor the delay.
- `device_removed` (401), `signature_invalid` (401, renew step),
  `account_not_active` (403), and the challenge-step bearer errors
  `auth_failed` and `revoked` (401) stop automatic renewal for that credential
  and log the code once at ERROR.
- `device_removed` also proves a removal. A computer then enters the
  removed-device state below.
- `account_deleted` (403, either step) means the account no longer exists
  (§5.8). It stops renewal and enters the account-deleted state below, not an
  error.
- Unknown, network and malformed failures back off without modifying the
  credential.
- A lost success reply is recovered by renewing again with the token still
  held: the service reissues the token.

**Writing the credential.** After the exchange, renewal checks the current
credential and replaces only `device_token` if the bearer still matches the
one used for the exchange.
The write is serialized with operator and metadata updates to prevent an older
token from being restored. In file compatibility mode, writers use the same
stable sidecar lock and atomic file replacement. Join receipts and tombstones
in current daemon sessions are persisted to the managed store; older metadata
in the credential is left unchanged by renewal. Success logs only the new UTC
expiry and does not reconnect an open control socket; push submission obtains
the current credential for each request.

**Expired credential.** HTTP 401 `device_token_expired` on the control upgrade,
and control close `4003 device_token_expired`, enter credential-expired
recovery: try renewal, and resume dialing on success. Only a terminal refusal
falls back to waiting for the credential to be replaced by hand; retryable
failures keep retrying. Other 4003 reasons keep their previous behaviour, and
`4001 revoked` starts a check (see "Removed device"). This expiry extension is distinct from revocation or
rotation: the old token remains valid until its original expiry.

**Deleted account.** HTTP 403 `account_deleted` on the control upgrade or on
renewal, and control or relay close `4011 account_deleted`, mean the account's
deletion has started (§5.8). The client enters a terminal account-deleted
state: it stops dialing the service and renewing, reports itself signed out
rather than failed, and keeps every local record (paired devices, their
access, its keys). It is never the account-key mismatch lockout, and it is
never retried. A later join to an account replaces the stored account and its
signing-key pin.

**Removed device.** A computer that was removed from its account signs itself
out, much as it does when the account is deleted. It discards its device token,
stops dialing and renewing, and reports itself signed out rather than failed. It
keeps its keys, its paired devices and their access.

Two things prove a removal:

- the computer removed itself, and the service answered `removed`;
- the renewal challenge answers `device_removed`.

Control close `4001 revoked`, HTTP 401 on the control upgrade and a renewal
answer `revoked` do not prove it: a replaced token gets the same answers. After
such a refused connection the client asks for one renewal challenge, and does not
use it. It asks at most once per refused attempt, inside the normal reconnect and
renewal backoff. Any answer other than `device_removed` or `account_deleted`
changes nothing. The same check follows a self-removal that is still `retiring`.

A computer may have been off when it was removed. So when a person joins it to an
account and it still has a token, it first asks the service once whether that
token still counts.

An expired token doesn't change any of this. The renewal challenge and the
renewal never look at the token's expiry, so an expired token can always renew
itself, however old it is, and a removed device with an expired token still
answers `device_removed`. Both check in this order: `rate_limited` (per network),
`auth_failed`, `account_deleted` (403), `device_removed` (401), `revoked` (401),
then everything else. Neither answers `device_token_expired`; if a client gets it
there, it counts as no answer.

The computer may join the same account again, with the same keys. The service
treats that as a first contact (§3.2). The computer remembers the account's
signing key until its next sign-in and refuses another key for the same account
(§2.2). A sign-in installed in the meantime is never ended by an answer about the
old one, even in the same account.

**Replacement.** A `401 device_removed` answer on either renewal route
(`POST /v1/device/token/renew/challenge` or `POST /v1/device/token/renew`) may
carry an optional member `"replaced_by": {"name": "Studio", "at_ms": "1798286400000"}`.
`at_ms` is a decimal string, as every number of the service; `name` is optional.
Only the removed computer's last token gets `replaced_by`, and only when another
computer of the account took its place; an older token, a plain removal and an
account without a name for that computer omit it (or omit `name`). A client
reads `replaced_by` leniently: a missing member, or one that can't be read (for
example `at_ms` not a decimal string), means a plain removal, exactly as today,
and never makes the answer unreadable. The name, when present, is filtered for
display as other names from outside are filtered (`display_safe`, with a blank
result treated as no name).

A computer that gets a readable `replaced_by` signs itself out exactly as for
any `device_removed`, and records the replacement in its store **in the same
transaction as its sign-out record** — either both are written or neither is.
The replacement row holds `id` (32 lowercase hex characters, computed locally
as the first 32 hex characters of SHA-256 over the UTF-8 bytes
`ck-replacement|v1|<x25519_pubkey_hex of this computer>|<at_ms as decimal>`;
readers treat `id` as opaque), optional `by` (the filtered name), `at_ms`
(number) and `state` (`replaced` or `kept`). Unlike the sign-out record, it
survives restarts, a new sign-in, a pairing and a change of account, and it is
in no trust export (a trust import leaves a local row alone). Order is by the
service's `at_ms`: a reader may compare two `at_ms` with each other, but never
with a time of its own clock. The newest row counts, hearing the same `at_ms` again adds no row and never
turns `kept` back to `replaced`, and a newer `at_ms` adds a new row with a new
`id` and `state: "replaced"` (an older `at_ms` is ignored). A direct caller can
turn the present row to `kept` after confirming it is them. The local
operations that expose and keep this state are in `push-wire.md` ("Whether
this computer was replaced"). Recorded service replies with and without
`replaced_by` are in
[`device-replaces-v1`](../test-vectors/device-replaces-v1/README.md).

**Copies of the same computer.** A computer that knows the local service's hash
of its system ID sends `CK-Device-Copy: v1 <copy> <counts_since_ms>` on every
`GET /v1/ws`, `POST /v1/device/token/renew/challenge`, `POST /v1/device/token/renew`,
`POST /v1/device/enroll/challenge`, `POST /v1/device/enroll` and
`POST /v1/device/pair/challenge` request. It does not send it on `POST /v1/device/pair`.
`copy` is the first 32 lowercase hex characters of SHA-256 over these UTF-8 bytes:
`ck-account-copy|v1|<own X25519 public key, 64 lowercase hex>|<system ID hash, lowercase hex>`.
`counts_since_ms` is the UTC Unix time in milliseconds when the person chose that
this copy replaces the old one (decimal, at most 15 digits), or `0` if nobody
answered. Without the hash, leave out the entire header. The service treats an
unknown header version or unreadable value as no header.

The service remembers the copy, its greatest `counts_since_ms` (no later than
the service's present time) and the service time when it took over. It keeps
nothing until a number above zero was accepted. A different copy with a higher
number takes over only after proving the device key in a control `hello`, a
completed renewal or a completed enrollment. An upgrade or challenge alone
does not take over, nor does `POST /v1/device/pair`. Equal numbers leave the
stored copy unchanged. At takeover the service closes the other copy's control
socket with `4001 revoked`, not a new close code. Two connections by the same
copy, or two copies both sending zero, still supersede with `4002`.

A lower-numbered copy gets `401 device_removed` on the upgrade or on either
renewal route, even with an older token, with
`"replaced_by": {"at_ms":"1798286400000","same_key":true}`. On either enrollment
route or the pair challenge it gets `409 device_replaced` with the same member,
before the service saves anything. The timestamp is the service's time of
takeover; there is no `name`, since the copies share a device entry. The entry,
token and registry row belong to the copy that counts and are not removed.
Removing the device entry from the service also forgets the copy it kept.

A client with the old copy signs out locally, never asks the account service to
remove the shared entry, and records the replacement with `same_key: true`; if
refused at sign-in while signed out, it writes only the replacement row. A close
with no body still needs the ordinary renewal challenge to learn why it was
closed. See [the recorded exchanges](../test-vectors/device-copy-v1/README.md).

**Vectors.** The test `rdv_renew::tests::cloud_vendored_renewal_vectors` runs
the client's production exchange, transcript and signature builder, HTTP
transport, reply parser and renewal actions against
`test-vectors/rendezvous-renewal/renewal.json`. That corpus is a byte-identical
copy of the rendezvous service's published `renewal-vectors-v1` tag, and its
provenance README records both published SHA-256 digests. The consuming test
and the vendored-file scanner enforce those digests, and the test asserts that
all 18 vectors load (8 challenge, 10 renew). The server's deliberately invalid
signature is injected only into its negative wire-input case, after building a
real proof. `rdv_control::tests::cloud_vendored_renewal_websocket_vector`
checks the published close code and reason through the control parser and
expiry recovery, including a successful renewal before dialing resumes.

### 3.4 Revoke / rotate effects

In accounts where approval is enforced, the existing human-admin entry points
first request a protected removal (§3.6). The effects below wait for the
recorded removal decision, and for confirmation from the service that owns the
credential that the exact target generation is disabled and cannot be installed
or published again (`owner_fenced:true`).

On device removal (`ck callosum devices remove`) or token rotation, the DO
atomically:

- bumps `token_version` and invalidates the old token;
- persists the signed tombstone (removal only, §5.4);
- closes that device's live control WS (`4001 revoked`);
- invalidates unconsumed relay grants;
- **pushes a revoke RPC to every RelayDO holding a live pipe for the device**
  (§7.5). Pipes MUST close within 5 s of the push.

There is never a window in which two tokens are valid.

The close code is the same for a removal and a rotation, so the client asks the
service which of the two it was. A removed computer signs itself out and can join
an account again (§3.3, "Removed device"). After a rotation it keeps its
credential until it is replaced.

### 3.5 Updating capabilities

`PUT /v1/device/capabilities` with `Authorization: Bearer <device_token>`
and body `{capabilities:[<token>, …]}` replaces the entire list in the
caller's own registry row. The caller is resolved from the authenticated device
token; the request cannot name another device. The list is required and
MUST satisfy §5.2, including sorted order and uniqueness; `[]` clears it.
A missing or malformed list is refused with HTTP 400 without changing the
row. The service fans out the full updated row in a signed `registry_delta`
with `change:"updated"`, under the §5.2 coalescing rules. This update changes
metadata only and grants no admission or trust authority.

Replies (normative). Every body is a JSON object, and a client decodes on
`error` only, never on `message` text:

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

#### 3.5.1 Renaming the device

`PUT /v1/device/name` with `Authorization: Bearer <device_token>` and body
`{"name":"<name>"}` changes the name in the caller's own registry row. As in
§3.5, the caller is the device that the token names, and the request can't name
another one. The service keeps the name given at enrollment (§3.1) until this
request changes it. A name that a device only says elsewhere, for example in the
`device_name` of a peer hello, never reaches the account.

The name has 1 to 64 UTF-8 bytes, no control characters and no `|`. The client
sends it in Unicode's composed form (NFC). The current name is accepted again.

A name that another live device of the account has isn't refused, because apps send
the name of their phone without a person being asked. The service stores a numbered
one instead, by the rule of §3.1. A device that has such a number already and sends
the name without it keeps its number as long as another one has the name, even if a
lower number has become free: `iPhone-3` stays `iPhone-3`, and nothing changes. If the stored name isn't the one that was sent,
the `200` has the header `CK-Device-Name` with the stored name's UTF-8 bytes in
base64url without padding. Its body stays `{"ok":true}`, which clients read
strictly.
Recorded exchanges are in `test-vectors/device-names-v1/`.

The replies are those of §3.5: `200` with `{"ok":true}`, and the same refusals
with the same meaning. `bad_request` also answers a name that breaks the rule
above, and a body with another or a missing member. Real exchanges are in
`test-vectors/device-name-put-v1/`.

### 3.6 Approval before a new computer gets access

**Lifecycle.** Clients that read the pending response ship before the service
emits it. Whether an account requires approval is a setting of the account at the
service. It is off for a new account, and nothing switches it on by itself. While it
is off, every enrollment, collection and computer pair is active immediately, so
whoever can sign in can add a device; using another computer still needs the
pairing with it. While it is on, the first-ever enrollment on an account is active
immediately; later enrollments go `pending → active | cancelled`. Losing every active device does
not reset this bootstrap. Pending means **no data-plane access**: no device
token, registry row, join event, signed device record, offers, relay,
worker token, permit or lease, and no authority to approve. A pending
enrollment exists only over HTTP; it is never a hello or registry variant. No
close code 4011 is introduced. Except for computer pairs, an active decision can
be collected only when `access_ready` is true. A cancellation can still win
before installation is acknowledged. An overdue pending enrollment remains
pending until the service decides it. After the 48-hour wait, the service decides
it by itself, unless the request has an `automatic_hold` (the values are listed
below).

**Waiting client.** An enrollment token is a separate status and collection
credential valid for seven days. It is never a device bearer and is never
accepted at `/v1/ws`.

- Save it and the enrollment id durably, separately from the active credential.
  In file compatibility mode, the daemon writes an owner-only journal beside
  the credential, using a unique temporary file in the same directory, then
  sync and rename. Do not write a device credential while pending.
- Foreground `ck callosum enroll` prints the locally derived code and asks the
  person to approve on another device. It polls again after the wait that the
  service names in `retry_after_s` or `Retry-After`: 5 s while the enrollment is
  younger than ten minutes, then 60 s. Without one it waits 60 s with ±20%
  jitter. After transport failures it waits 10 s, then twice as long each time,
  up to 300 s. Ctrl-C leaves custody intact, and a later
  `ck callosum enroll --resume` resumes without a human login.
- Record when the current bearer was received and refresh after six days of
  uninterrupted waiting, or after the service refuses an expired status
  bearer. Only refresh-challenge and refresh tolerate expiry. Refresh may use
  the challenge's newer canonical enrollment version after checking the exact
  account, id, roster, full keys and fingerprint; it authorizes no decision.
  Fetch status immediately after refresh and replace the cached view. Collect
  and withdraw still require the current view version.
- On approval, collect with a target-key possession signature, use the normal
  credential and key installation journal, and delete the enrollment token
  **only after successful installation**.
- Cancellation and permanent enrollment refusals end the wait and delete the
  stored token. Never infer activation.
- Daemon health is `waiting_for_approval`, not broken. No control socket is
  attempted for an enrollment that matches both configured keys, even if an
  old credential exists, and neither the socket nor possession renewal may
  use that old credential. If the journal cannot be read, control backs off and
  retries the read before dialing. A stale journal for other keys is ignored with
  one mismatch warning and cannot disable the active computer. Successful
  installation replaces the credential and deletes the matching journal, so
  the ordinary control path resumes.

**Scalars.** All objects below are closed (no unknown or duplicate members),
and responses carry `Cache-Control: no-store`. `retry_after_s` is an HTTP-only
nonnegative JSON integer, an exception to §1.2's no-number rule; versions,
generations and times remain strings. Ids are canonical uppercase ULIDs
(`[0-7][0-9A-HJKMNP-TV-Z]{25}`). Keys and fingerprints are 64 lowercase hex
characters; signatures are 128 lowercase hex characters. Counters and times are
canonical unsigned decimal strings no greater than 9007199254740991. Versions
and approval and owner generations are positive; a lifecycle generation may be
zero. The nonce of these routes is 32 bytes in canonical unpadded base64url (43
characters), unlike the hex nonce of enrollment. Only the server checks expiry
and spending, against its own clock. Clients fetch, compare the echoed
context, reconstruct and sign at once, and never compare with local wall time.
After `challenge_expired` or `challenge_spent`, fetch and sign again at most
once, then report the refusal. A changed card context requires the card to be
shown and confirmed again, never a silent substitution.

**New values in the lists of joins and removals.** The service sends a new sign-in
method, state, hold, failure or member in these lists only to programs that have
announced a capability for it (§3.5). Everybody else gets the nearest old value,
which is `legacy_unknown` for a sign-in method. The capability `approval-rows-v1`
says how a program reads the lists: entry by entry. An entry that it can't read is set
aside and counted, the others are shown, and nothing is signed that isn't fully
understood. A program without it can refuse the whole list for one such entry.
Every computer announces it, and an app that reads the lists through
`cortexkit-fed-client` can.

The following templates give the exact shapes. X25519 is present only for
rendezvous targets, and **absent, not null**, for machine targets in combined
views. No server supplies a verification code.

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

**Members.** Enrollment state is `pending|active|cancelled`. To a device whose
enrollment was removed before the device collected it, the service sends
`cancelled`. A client takes `removed` in the same way.

- `predecessor` is null for an addition. For a replacement it is the closed
  object `PredecessorView` naming the exact device being replaced; approval
  also retires that predecessor, which MUST be displayed. It has no other
  members: no roster, name or public keys. The roster of the enclosing
  `EnrollmentView` or `ActionChallenge` selects the `device_id` grammar
  (rendezvous: 64 lowercase X25519 hex; machine: canonical key ULID).
  `approval_generation` is a positive canonical decimal string, and
  `approval_fingerprint` is 64 lowercase hex under F (below). Replacement across
  rosters is forbidden. Because the predecessor's keys are never sent, a client
  recomputes no code for it; the card shows the id and a prefix of the
  approval fingerprint.
- Transcript A takes its three predecessor fields only from
  `ActionChallenge.predecessor`: the literal `-` three times when that is null,
  and otherwise exactly `device_id`, `approval_generation` and
  `approval_fingerprint`. A challenge whose predecessor differs from the view's
  is refused before signing.
- `projection_failure` is null or
  `enroll_limit|backlog_capacity|replacement_conflict|invalid_projection`.
- `automatic_hold` is null or
  `coverage_incomplete|security_email_unavailable|recipient_unusable|capacity_unavailable`.
- `signin_method` is stored provenance,
  `email|github|passkey|apple|google|legacy_unknown`, never inferred from a
  JWT; `legacy_unknown` is used only to backfill older rows.
- Removal `kind` is `revoke|rotate-token` (the machine roster supports only
  revoke). Removal `state` is
  `pending|cancelled|retiring|removed|rotated|superseded`. The cleanup fields
  are booleans.

**Routes.** The rendezvous route inventory follows. Every success is HTTP 200,
and a GET has **no body**. Authentication columns use these letters:

- E: an enrollment bearer scoped to the id and target.
- RD: an active, installed rendezvous device bearer, never a human login.
- H: the existing human bearer.
- S: a bearer-free lookup of the device's own key tuple, with a D signature by
  the stored key required before any mutation.
- P: the target computer's Ed25519 possession proofs (`collect`, `refresh`,
  `withdraw`).
- A: an active computer's Ed25519 enrollment approve or cancel proofs.
- D: an active computer's Ed25519 removal authorize or cancel proofs.

These proof families and their domain-tagged transcripts are distinct from
ordinary enrollment and from device-token renewal.

| Method and path | Auth | Exact request JSON | Exact success JSON |
|---|---|---|---|
| GET `/v1/device/enrollments/:id` | E | No body | `{"enrollment":<EnrollmentView>,"retry_after_s":5}` |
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
| POST `/v1/device/revoke` or `/v1/device/rotate-token` (existing routes, new responses) | H | `{"x25519_pubkey_hex":"<64-hex>"}` | `{"status":"pending","removal":<RemovalView>}` or `{"status":"retiring","removal":<RemovalView>}` or completed local `{"ok":true}` |

**Computer pairs.** One approval adds the vault's account machine key and the
Connected Devices keys. Submit the machine-enrollment authorization and
attestation with the three public keys and device metadata to
`/v1/device/pair/challenge`, then send the authorization, challenge id and
distinct possession proofs for the three keys to `/v1/device/pair`. The
registration reply carries one enrollment view, a bearer for each half and a
retry delay. The exact pair request and response shapes, proof bytes and replay
behavior are specified by
[`device-approval-pair/pair-flow.json`](../test-vectors/device-approval-pair/pair-flow.json)
and the transcript vectors in that directory.

A pair registration whose reply was lost doesn't lock the computer out. An exact
repeat of `POST /v1/device/pair` gets the current reply for 24 hours from the moment
the service stored it, even when the challenge or the sign-in has expired since. So
within that time, a 401 `auth_failed` proves that the request never counted. Later,
or when the computer kept nothing of the request, the person signs in again: a new
challenge and registration with the same three keys and platform answers with the
computer's own request, if that one still waits or is active, with fresh tokens for
both halves and without a second approval. `enroll_conflict` remains when one of the
three keys differs, or when the Connected Devices half has renewed its token since.
409 `key_retired` means that the account machine key was in use before, in this or
another account, and isn't live anywhere now, for example after a removal: the
computer has to make a new one.

**A full account.** An account has room for 50 devices, computers included, and for 20
computers with an account machine key. A device that would join at once, without an
approval, gets 409 `enroll_limit` at `/v1/device/enroll` and `/v1/device/pair` when the
50 are there, and 409 `key_limit` at `/v1/device/pair` when the 20 are. Both are final,
without `Retry-After`, and nothing is stored: the person removes a device that they
don't use and signs in again. Where a device waits for an approval, the request is taken
as usual, and approving it answers `activation_pending` as long as the account is full.

A pair view has `roster: "pair"`, the Connected Devices X25519 public key as
`device_id`, both Connected Devices public keys, and
`machine: {key_id, ed25519_pubkey_hex}` for the account machine key. Pair
possession and action challenges likewise carry that `machine` member with
`target_roster: "pair"`; it is absent on other rosters. A pair adds a computer,
so its predecessor is null. The approval fingerprint and code bind all three
keys. Each half uses its own enrollment bearer and possession proof on its own
service. When the enrollment is active, one half can collect before `access_ready`
is true; that flag becomes true only when both halves are in. The pair still
waits on a retryable `activation_pending` refusal without provisional access.

**Linking the two entries of this computer.** Connected Devices follows the
shared cloud contract `computer-link-v1/contract-draft-2.md`. After a join, after
the push service confirms sign-in on startup, and once a day with up to an hour
of spread, it asks the account service whether the two current entries are
linked. It uses a vault token scoped to `cortexkit-computer-link` and signs a
fixed `ck-computer-link-v1|` statement only if the service asks to move the link.
It does not ask while the computer is leaving or held as a copy or replacement.
The vault keeps a caller's declared rights as they were when the route was opened,
so each request for this token uses a new route. If the vault answers `not_found`,
Connected Devices asks again after five seconds, then at growing intervals of at
most an hour.

**Removal.** Removal lists combine both rosters, are ordered by
`(created_at_ms,removal_id)`, return 50 per page, and use an opaque cursor bound
to the account. Self-revoke needs no unexpired device bearer. Revoking or
rotating another device starts at the unchanged H admin route, and then a
second computer authorizes the returned id with D. There is no separate signed
initiation route and no signature member in admin bodies. Rotating the same
target needs another device or the protected delay; ordinary possession renewal
is not admin rotation.

Before any network call that starts a removal, the CLI looks up the exact
X25519 id in its local, account-bound, signature-verified registry projection,
recomputes F from both keys, shows the name and platform, and requires the code
to be retyped. If the full keys, the membership or a matching
account-signing-key binding is missing, or a tombstone exists, the CLI requires
a daemon sync and sends nothing. The returned RemovalView must match those confirmed keys and that
fingerprint before D authorization; no second retype is needed. A legacy H
`{ok:true}`, from a service that does not yet hold removals for approval, is
reported plainly as already completed. Its code comparison still precedes the H
request. The additive local store migration is version 51, so a rollback must
use a binary that supports that schema. Writes of the full-key projection share
the verified registry transaction; withdrawal, omission and tombstoning clear
keys. A change of key identity invalidates cards, just as it invalidates QR
membership.

**Command line.** The CLI surface is `ck callosum devices list | approve
[join|removal] <id> | cancel [join|removal] <id> | remove <device>|this-computer
[--rotate-token] | remove --removal <id> | removal-cancel <id>`. These commands
run through the local daemon and take no key or credential flags. Starting the
removal of another device additionally requires `--account-file` (owner-only,
holding a nonempty human bearer). A name or fingerprint is looked up only in
the account's signed device list held by this computer and must match exactly
one device; the person still compares the full card and types the 12-digit code,
and what's sent stays the full key. `--store` (or the normal daemon store
resolution) selects the local registry copy. `ck callosum withdraw` cancels
this computer's own enrollment.

A computer uses its current device token for these operations. Before a removal
it renews a token that has expired by its own clock; the approval operations
below renew one only when the service refuses it as expired. It never renews a
valid token for them, because the service renews a device's token at most once an
hour. Self-revoke uses no device token. These routes need a
valid, unexpired, active, installed rendezvous device bearer, not a newly
renewed token. Mutations also need their own fresh enrollment approve or cancel
(A) or removal (D) challenge proof.

- Only HTTP 401 `device_token_expired` triggers one possession renewal and one
  retry. HTTP 401 `revoked` (including a stale token id or version) refuses
  without renewal.
- Reads, answer preflight and answer submission share the renewal instance of
  the daemon's timer, including its retry deadline and token reuse.
- Caller authorization and parameter checks precede preflight. Code and
  context validation and operator confirmation precede action signatures. An
  expired preflight may renew possession before the code check, but renewal
  never approves the answer.
- Renewal refusals use `fed_device_approval_refused` with `cloud_code`,
  `http_status` and `retry_after_s`, including the remaining delay on a
  backed-off retry.

**Cards.** Cards show bounded, untrusted names as escaped text, the platform,
the stored sign-in method, the creation time, the state, the full id and the
locally computed 12-digit code in three groups of four. An approval card says
**"Turns on by itself at <time> unless cancelled"**, with any hold and any
provisional or lower-bound explanation beside it. Approval and removal
authorization require retyping the target device's 12 digits; `y` is never
enough. Resolved cards have no actionable confirmation.

**Fingerprint and signatures.** F is SHA-256 over the exact UTF-8 pipe string
`ck-device-fingerprint-v1|rendezvous|<x25519_hex>|<ed25519_hex>` or
`ck-device-fingerprint-v1|machine|<ed25519_hex>`. The full lowercase digest is
the approval fingerprint. The first eight digest bytes, read as a big-endian u64
modulo 1000000000000, give 12 zero-padded digits displayed `dddd-dddd-dddd`.
This is not the legacy machine key fingerprint. Recompute it from the full keys
and refuse a mismatch. The enrollment-action (A), target-possession (P) and
removal-action (D) signatures use the typed builders and the byte-for-byte
published vectors in `test-vectors/device-approval/rendezvous.json` (tag
`device-approval-vectors-v1.1`): raw Ed25519 over UTF-8, with no additional
hash. Every signing input comes from the fetched challenge, never from guessed
counters or ids. The echoed account, target id and roster, full keys, approval
fingerprint, operation id and version, actor, and action or purpose MUST match
the requested and displayed context, and the returned `transcript` MUST equal
the reconstruction.

**Refusals.** New refusal bodies are exactly `{"error":"<code>"}`, with an
integer `retry_after_s` only on a retryable 429 or 503 and a matching
`Retry-After`. The existing enroll and admin parser and authentication names
remain unchanged. Common refusals on the new routes:

| HTTP | Codes | Client action |
|---|---|---|
| 400 / 413 | `invalid_request` / `payload_too_large` | Refuse unchanged context |
| 401 | `auth_failed`, `signature_invalid`, `approver_removed` | Refresh an expired enrollment credential only through P refresh; otherwise refuse |
| 403 | `device_pending`, `device_approval_required`, `signin_context_required`, `account_not_active` | A pending collect waits; there is no human-login bypass; an account lifecycle failure is terminal |
| 404 | `enrollment_not_found`, `removal_not_found` | Missing or inaccessible, with no disclosure across accounts |
| 409 | `challenge_expired`, `challenge_spent`, `enrollment_conflict`, `enrollment_cancelled`, `enrollment_already_active`, `approver_changed`, `sequence_exhausted`, `removal_conflict`, `removal_already_decided` | Fetch a fresh challenge at most once for expired or spent; otherwise refresh the view or report the refusal; cancellation is terminal |
| 429 | `rate_limited`, `pending_limit`, `challenge_limit`, `enrollment_cooldown` | Wait the supplied delay only |
| 503 | `approval_unavailable`, `account_check_unavailable`, `activation_pending` | Retry without provisional access |

A status GET returns a successful cancelled view. Collection while pending is
403 `device_pending`; projection lag is 503 `activation_pending`; collection of
a cancelled enrollment is `enrollment_cancelled`. Cancellation after installation
is acknowledged requires a removal (`enrollment_already_active`). An exact
replay of a committed proof returns the stored result, never a second
operation. Machine routes and phone P-256 action-key registration are separate
clients; this computer client does not implement them. Only builds that
implement §5.7 advertise the control-notice capability.

**Refusals of each route.** A code belongs to a route. A client treats a code
that its route's rows don't list, or a listed code with another status, as an
unreadable answer, never as a known refusal. After a signed request such an
answer leaves the outcome open; "After a signed request" below says what to do.

Every route can answer 400 `invalid_request`, 403 `account_not_active` (except
the self-removal challenge), 403 `account_deleted`, 429 `rate_limited` and 503
`approval_unavailable`. Every POST can also answer 413 `payload_too_large`.
Two of these need care:

- `rate_limited`: the service sends it today on the registration, the
  self-removal challenge, the possession challenges, and wherever an answer of
  a device or phone is signed. The recorded phone set lists it for every route,
  so clients accept it everywhere.
- `approval_unavailable` after a signed request leaves the outcome open too: the
  decision may be stored although a later step failed.

An unexpected fault is 500 `{"error":"internal","message":"internal"}` on any
route. It says nothing about what was stored, so clients treat it as an
unreadable answer.

The credential is checked first. A device bearer gets 401
`device_token_expired`, 401 `revoked` or 401 `auth_failed`; the last two carry
one more member, a text `message`, which clients ignore. An enrollment bearer
gets 401 `auth_failed`. The two self-removal routes take no bearer. A client
that sends no readable bearer at all also gets `auth_failed` with a `message`.

`revoked` on these routes doesn't say that the device was removed. The service
sends it also for a token that was only replaced by a newer one. A client MUST
NOT sign the person out or report a removal because of it. Only the token
renewal can tell: it answers `device_removed`. A phone MUST treat `revoked` like
`device_token_expired`: renew the token and start again. A computer refuses the
one call without renewing, as its command line does above.

The table lists what each route can answer beyond that:

| Route | Step | 401 | 403 | 404 | 409 | 429 | 503 |
|---|---|---|---|---|---|---|---|
| `GET /v1/device/approvals`, `/v1/device/removals`, `/v1/device/merges` | list | `approver_removed` | | | `approver_changed` | | |
| `/v1/device/approvals/:id` | challenge | `approver_removed` | `device_approval_required` | `enrollment_not_found` | `approver_changed`, `enrollment_cancelled`, `enrollment_already_active` | `challenge_limit` | |
| `/v1/device/approvals/:id` | decide: approve | `signature_invalid`, `approver_removed` | `device_approval_required` | `enrollment_not_found` | `challenge_expired`, `challenge_spent`, `approver_changed`, `sequence_exhausted`, `enrollment_conflict`, `enrollment_cancelled`, `enrollment_already_active` | | `activation_pending` |
| `/v1/device/approvals/:id` | decide: cancel | `signature_invalid`, `approver_removed` | `device_approval_required` | `enrollment_not_found` | `challenge_expired`, `challenge_spent`, `approver_changed`, `sequence_exhausted`, `enrollment_conflict`, `enrollment_cancelled`, `enrollment_already_active` | | |
| `/v1/device/removals/:id` | challenge | `approver_removed` | `device_approval_required` | `removal_not_found` | `approver_changed`, `removal_already_decided` | `challenge_limit` | |
| `/v1/device/removals/:id` | decide: authorize | `signature_invalid`, `approver_removed` | `device_approval_required` | `removal_not_found` | `challenge_expired`, `challenge_spent`, `approver_changed`, `sequence_exhausted`, `removal_conflict`, `removal_already_decided` | | |
| `/v1/device/removals/:id` | decide: cancel | `signature_invalid`, `approver_removed` | `device_approval_required` | `removal_not_found` | `challenge_expired`, `challenge_spent`, `approver_changed`, `sequence_exhausted`, `removal_already_decided` | | |
| `/v1/device/removals/self` | challenge | | | `removal_not_found` | | | |
| `/v1/device/removals/self` | decide | `signature_invalid`, `approver_removed` | `device_approval_required` | | `challenge_expired`, `challenge_spent`, `approver_changed`, `sequence_exhausted`, `removal_conflict` | | |
| `/v1/device-action-keys` | challenge | `approver_removed` | | | `approver_changed`, `phone_action_key_conflict` | `challenge_limit` | |
| `/v1/device-action-keys` | decide: register | `signature_invalid`, `approver_removed` | | | `challenge_expired`, `challenge_spent`, `approver_changed`, `phone_action_key_conflict` | | |
| `/v1/device/merges/:id` | read | | | `merge_not_found` | | | |
| `/v1/device/merges/:id` | challenge | `approver_removed` | `device_approval_required` | `merge_not_found` | `approver_changed`, `merge_already_committed` | `challenge_limit` | |
| `/v1/device/merges/:id` | decide: cancel | `signature_invalid`, `approver_removed` | `device_approval_required` | `merge_not_found` | `challenge_expired`, `challenge_spent`, `approver_changed`, `sequence_exhausted`, `merge_already_committed` | | |
| `/v1/device/enrollments/:id` | read | | | `enrollment_not_found` | | | |
| `/v1/device/enrollments/:id` | challenge (all three purposes) | | | `enrollment_not_found` | `enrollment_cancelled` | `challenge_limit` | |
| `/v1/device/enrollments/:id` | decide: collect | `signature_invalid` | `device_pending` | `enrollment_not_found` | `challenge_expired`, `challenge_spent`, `sequence_exhausted`, `enrollment_conflict`, `enrollment_cancelled` | | `activation_pending` |
| `/v1/device/enrollments/:id` | decide: refresh | `signature_invalid` | | `enrollment_not_found` | `challenge_expired`, `challenge_spent`, `approver_changed`, `sequence_exhausted`, `enrollment_conflict`, `enrollment_cancelled` | | |
| `/v1/device/enrollments/:id` | decide: withdraw | `signature_invalid` | | `enrollment_not_found` | `challenge_expired`, `challenge_spent`, `sequence_exhausted`, `enrollment_conflict`, `enrollment_cancelled`, `enrollment_already_active` | | |

Three codes of the table need care:

- `removal_conflict` on `decide: authorize` means that the removal is already
  stored and only a later step failed. A client MUST treat it like a missing
  answer and MUST NOT show the device as "not removed". It never comes for
  `decide: cancel`.
- `enrollment_conflict` on a decision is also the answer for a card that another
  device decided after the challenge was fetched; `enrollment_cancelled` isn't
  guaranteed there. The client reads the list again and shows what it says.
- `merge_already_committed` also comes when the merge was cancelled. A client
  MUST NOT show it as "merged".

**When a list is empty.** The list of merges (accounts waiting to be linked)
answers for every account, because a merge waits for the person on every account.
The lists of joins and removals are empty unless the account requires approval
(`preparing` or `enforced`). A device that the approval service doesn't know yet
gets an empty list of merges with 200, not `approver_removed`, so an empty list
never says that this device was removed. An earlier service answered with an empty
list of merges, too, unless the account required approval; reading and cancelling
one merge worked for every account.

**After a signed request.** The service keeps the answer of a used challenge and
returns it to the same signature, also after the challenge has expired. It does
so until seven days after the expiry; from then on the answer is
`challenge_expired`. So a signed request can be repeated without a second
signature, and it never counts twice.

- A phone that gets no usable answer to a signed decision or key registration
  MUST send exactly the same request once more: the same route, `challenge_id`
  and signature. No usable answer is a lost connection, an answer that can't be
  read, a 5xx other than a refusal that the route's row lists,
  `approval_unavailable`, and `removal_conflict` on `decide: authorize`.
- It MUST NOT send the request a third time. The repeat follows after about one
  second, and both together stay within the 30 seconds that a request may take.
- If the repeat brings no usable answer either, the outcome is unconfirmed: the
  decision may have counted. The phone reads the list and shows what it says.
  The same holds when the repeat gets a refusal that doesn't depend on the
  challenge, such as `revoked` or `rate_limited`, because the service may give
  it before it looks for the stored answer.
- `GET /v1/device/removals` keeps decided removals. After an unconfirmed
  `authorize`, the phone finds the outcome there under the same `removal_id`, as
  `retiring` or `removed`.
- A computer repeats its signed decisions, and its removal of itself, in the same
  way and with the same limits.
- A device's removal of itself (`/v1/device/removals/self`) is the exception.
  After the expiry its repeat answers `challenge_expired` although the removal
  may count, so a client MUST NOT take that answer as "not removed".

**A phone's removal of itself.** The requests are the ones in the table above,
without a bearer, so an expired token doesn't matter. Which key signs depends
only on whether this phone has registered an approval key:

- **It has:** it puts its `phone_key_id` where a computer puts `-`, and signs with
  the approval key under the tag `ck-phone-device-removal-authorize-v1`. Its
  device key isn't accepted then. A phone that lost its approval key needs a
  fresh sign-in or another device.
- **It has none:** it does what a computer does, with `-` and its device key under
  the tag `ck-device-removal-authorize-v1`.

A challenge asked for with the wrong one of the two answers `removal_not_found`,
as for a device that is no longer in the account. If the phone registers its
approval key between the two requests, the second one answers `approver_changed`;
the phone then asks for a new challenge.

**Phones.** A phone answers with a P-256 key in its secure hardware, not with
its Ed25519 device key. It registers that key once for each enrollment:

| Method and path | Auth | Exact request JSON | Exact success JSON |
|---|---|---|---|
| POST `/v1/device-action-keys/challenge` | RD | `{"p256_pubkey_hex":"<130-hex>"}` | `{"account","lifecycle_generation","challenge_id","nonce","expires_at_ms","device_id","approval_generation","phone_key_id","p256_pubkey_hex"}` |
| POST `/v1/device-action-keys/register` | RD + both proofs | `{"challenge_id":"<ULID>","ed25519_sig_hex":"<128-hex>","p256_sig_hex":"<128-hex>"}` | `{"account","lifecycle_generation","device_id","approval_generation","phone_key_id","p256_pubkey_hex"}` |

- `p256_pubkey_hex` is the uncompressed SEC1 point (`04`, x, y) in lowercase hex.
  `device_id` is the phone's X25519 key. The challenge has no `transcript`.
- Both proofs sign the same fields under their own tag:
  `<tag>|account.cortexkit.io|<account>|<lifecycle_generation>|<device_id>|<approval_generation>|<phone_key_id>|<p256_pubkey_hex>|<challenge_id>|<nonce>|<expires_at_ms>`.
  The device key signs `ck-phone-action-key-register-device-v1`, the approval
  key `ck-phone-action-key-register-enclave-v1`.
- An enrollment has one approval key. Registering the same key again returns the
  same `phone_key_id`; another key is `phone_action_key_conflict`.
- The phone's approval and removal lines have the fields of A and D, with
  `phone_key_id` in place of the `-` of `actor_key_id`, and the tags
  `ck-phone-device-approval-v1`, `ck-phone-device-cancel-v1`,
  `ck-phone-device-removal-authorize-v1` and
  `ck-phone-device-removal-cancel-v1`. The service chooses them by the key that
  the phone registered; the requests are the ones above.
- A P-256 signature is ECDSA over the SHA-256 of the line, sent as 64 bytes `r`
  then `s` in lowercase hex, with the lower of the two valid `s` values. DER,
  zero, numbers out of range and the higher `s` are refused.
- Each signature asks a person, so a phone never fetches and signs again by
  itself; it only repeats a request that is already signed, as described above.
  After `challenge_expired`, `challenge_spent` or a changed card it shows the
  card again. The one fresh attempt above is for a computer's key, which asks
  nobody.

The account service's recorded phone set, `device-approval-phone-v1`, is copied
to `test-vectors/device-approval-phone/`.

## 4. Control WebSocket

Computers with copy information send `CK-Device-Copy` on the upgrade per §3.3
("Copies of the same computer"). A `401 device_removed` naming a same-key
replacement can be used directly if its body is available; otherwise the renewal
challenge after the refused upgrade is sufficient.

- The device opens `GET /v1/ws` with subprotocol `rdv-v1` and
  `Authorization: Bearer <device_token>`. The Worker validates the token's
  shape and routes to the DO. The DO sends a `hello_challenge` (a challenge row
  per §2.4), and the device answers with the dual PoP over the `hello` context
  (§2.3). A wrong or expired proof closes `4003 auth_failed`. A stale token
  version closes `4001 revoked`.
- After hello the DO sends `registry_snapshot`, the session barrier, which is
  always the first frame carrying `server_seq`. Freshly dispatched backlog
  intents follow: undelivered tombstones and join events, and the current
  approval, removal and merge notices for capable readers (§5.7). Retention is
  per §5.5. Persisted rows are unsigned intents, signed at dispatch; they are
  never stored as pre-signed envelopes.
- There is one control WS per device. A second successful hello closes the
  first with `4002 superseded`: the last one in wins.
- **Sequence discipline.** Every device→DO message carries `seq`, a canonical
  decimal string no greater than 9007199254740991 (2^53 − 1). This is the
  same bound as the §3.6 counters, and it applies to `server_seq` too; a
  larger value is a protocol error in either direction. `seq` is monotonic
  **per WS session** and starts at "1". The DO's last-seen value resets with
  each new proven session; the hello challenge, not `seq`, prevents replay
  across sessions. `seq ≤ last_seen` closes `4008`.

  After hello, AccountDO→device control messages carry `server_seq`, which is
  **monotonic and contiguous per recipient device**. Numbering per account
  cannot support gap detection: targeted messages would consume
  account-global numbers that other devices never see, so every offer, grant
  or refusal would look like a false gap elsewhere. `hello_challenge`
  (pre-auth), RelayDO messages (`relay_ready`, relay challenges) and HTTP
  response payloads are outside the `server_seq` domain.

  **Participating frame kinds (normative, exhaustive).** A frame kind either
  consumes a sequence number from the per-recipient counter or it does not;
  there is no third category. A client MUST advance its cursor on a
  participating frame even when it discards the contents.

  | frame kind | participates |
  | --- | --- |
  | every `signed` payload (`registry_snapshot`, `registry_delta`, `tombstone`, `connect_offer`, `connect_accepted`, `device_joined`, `device_joined_receipt`, `resync_required`, `epoch_push`, `device_approval_pending`, `device_approval_resolved`, `device_removal_pending`, `device_removal_resolved`, `device_merge_pending`, `device_merge_resolved`, `account_deletion_pending`, `account_deletion_resolved`, `computer_added`) | yes |
  | `relay_grant` (plain, unsigned) | yes |
  | `refusal` (plain, unsigned) | yes |
  | `hello_challenge`, `relay_challenge`, `relay_ready` | no (connection-scoped handshake frames) |
  | `pong` (the DO's WebSocket-layer automatic answer to a text `ping`, sent outside the dispatcher at any time, even before the barrier) | no |

  Being plain rather than signed does not imply exclusion. `relay_grant` and
  `refusal` are both unsigned, and both take a number from the dispatch queue:
  the service enqueues a refusal as an intent exactly as it does a grant.

  `server_seq` sits inside each signed payload, not on the envelope. The
  service sets it on every dispatched payload, `epoch_push` included (§6.4.1).
  A client reads the cursor from the payload.

  A client that skips the cursor for a participating kind leaves
  `expected_next` behind, so the next frame reads as a gap and forces a full
  registry resync. This hurts most when it is least affordable. Refusals
  cluster when the dial ladder is falling through rungs on a poor link, so the
  spurious resyncs arrive in bursts on a metered, high-latency connection.

  Normative rules:

  - **What a client may rely on.** Within one control session the numbers are
    contiguous, and no number ever carries two different payloads. Across
    sessions they only grow: a session starts above every number of the
    sessions before it, with a gap of any size. The numbers belong to
    (account_id, recipient x25519_pubkey), and a new pubkey, including a
    re-enrollment under one, starts anew. How the service keeps this is its own
    matter; the next three rules are what it has to hold on the way.
  - **Dispatch.** The DO actor is not atomic across awaits, because async
    signing opens its input gate. So one dispatcher per session takes the
    messages in order: it assigns the number, builds and signs the final bytes,
    and sends them, and it never dispatches n+1 while n is pending. Queued
    messages are unsigned intents. A pre-signed envelope would freeze a
    `server_seq` before the dispatch order is known.
  - **Lost memory ends the session.** The queue may live in memory. Then the
    socket itself carries what a service without its memory needs to know: the
    highest number assigned, written before that message is sent; whether
    anything is waiting to be sent, written in the same synchronous step that
    decides it; and the revision of the account's device list that the client
    was last told. That revision counts who belongs to the account and with
    which keys: joins, removals, re-enrollments and changed keys. `online` and
    `offline` don't raise it, because nobody trusts a device for them. A
    service that wakes up without its memory MUST close a control session with
    `1012` if a message was assigned and may not have been sent, if anything
    was waiting, or if the revision has moved on since. It never resumes such a
    queue and never guesses. An update that the service has stored and will
    still send, such as held-back addresses, names or capabilities, isn't a
    reason to close. The client treats `1012` like a lost connection, and the
    next session's snapshot has everything. An idle session with nothing owed
    stays open through a hibernation.
  - **Numbers between sessions.** The counter's durable value is an upper
    bound: the service raises it before it uses a number above it, and may raise
    it by a whole block for a session. Unused numbers of a block are never sent.
  - **Session rollover.** Generation fencing decides what happens to the
    waiting messages when the control session dies or is superseded.
    `session_generation` is durable. A new proven hello bumps it in one
    synchronous transaction. Every send is conditional on its session still
    being the active one, so a signing that completes after the supersession
    can't dispatch. Messages of an old session are dropped with it.

    Fencing disposition for every dispatched class (exhaustive):

    - Frames bound to `of_seq` (refusals, the opener's `relay_grant`) are
      dropped with their session. Replaying one onto a new session would
      correlate it to the wrong request.
    - Signaling without `of_seq` (`connect_offer`, `connect_accepted`, the
      target's unsolicited `relay_grant`) is dropped. These answer a live
      signaling exchange whose peers drive it again: offer expiry, dial
      failure and a `relay_open` retry are the recovery paths, exactly as if
      the message were lost in flight.
    - Logical state sourced from the backlog (`tombstone`, `device_joined`,
      redeliveries of `device_joined` backed by join evidence per §5.5, and the
      six approval, removal and merge notices of §5.7) is not lost. The
      durable source rows survive: the §5.5 delivery state and evidence
      sidecar, or the durable notice inbox for §5.7. After the new session's
      barrier snapshot, the dispatcher sends them anew from source state, with
      fresh numbers and once per item and session. An item that was sent but
      not acknowledged is sent again, too. That is at-least-once delivery,
      which is explicitly legal: the same-n rule constrains one n, not one
      logical item.
    - `device_joined_receipt` is dropped. A receipt's source is the
      (recipient, join_event_id) delivery-row state itself. If the ack changed
      the row before the crash, the client recovers by acking again and gets a
      fresh receipt under the no-op semantics of §5.3. The DO never
      rematerializes receipts.
    - `resync_required` and `registry_delta` (including coalesced updates) are
      superseded by the new barrier snapshot itself, because the snapshot is
      the resync. Deltas rematerialize from current registry state only if
      they are newer than the snapshot; otherwise nothing is sent.
  - **Session staleness.** No intent ever crosses sessions. Intents are scoped
    to a session generation; only durable source state crosses sessions,
    through rematerialization.
  - **Client cursor** (per session, not persisted). After hello, the first
    frame carrying `server_seq` that the DO sends MUST be a signed
    `registry_snapshot`: the session barrier. Every backlog item, receipt,
    queued offer and live message queues behind it. The client cursor is
    uninitialized until that snapshot verifies, and then
    `expected_next = snapshot.server_seq + 1`. A frame carrying `server_seq`
    that arrives before the barrier breaks this rule: the client does not act
    on it, closes, and reconnects for a fresh barrier.

    The snapshot embedded in the enrollment HTTP response is cursor-inert. It
    carries account state but is outside the `server_seq` domain. Only a
    control-WS barrier snapshot seeds the cursor. The service does not emit
    a `server_seq` field in that snapshot. If one is present, a consumer MUST
    ignore it for cursor purposes, and a consumer MUST NOT require it to be
    present. The field was only ever a placeholder `"0"`, never a sequence
    number or a position.

    A general lesson follows from that field: consumers build on a field that
    a specification says MUST be ignored, because a signed payload carrying a
    plausible value cannot be told apart from one carrying a meaningful one.
    Prefer not emitting such a field to documenting that it means nothing.
  - **Gap.** On `server_seq > expected_next`, verify the signature first. If
    it is valid, do not act on the frame or on any later non-snapshot frame;
    close, reconnect, and reconcile against the fresh session's barrier
    snapshot as authoritative. This uses the §5.5 resync semantics, including
    treating locally known peers absent from it as tombstoned-equivalent.
    Exception: a verified signed `registry_snapshot` arriving with any
    `server_seq` is always authoritative. It resets the cursor (below) and ends
    the quarantine without a reconnect. Plain (unsigned) frames have no
    signature to verify, so a plain frame at a gap is quarantined by sequence
    alone. A regression (`≤` last seen) or an exact duplicate is dropped and
    counted and never acted on. An exact duplicate is byte-identical to the
    frame already acted on at that n. A service up to r7 could send one after a
    crash. A different payload at an already-seen n is a
    signing-authority violation: drop it, count it, and close.

    Precedence: the exact-duplicate rule is checked before the snapshot
    exception. A byte-identical redelivery of an n already acted on is dropped
    even when it is a `registry_snapshot`, so it never re-applies a snapshot. A verified snapshot that differs
    from the frame seen at that n, or arrives at an n not yet seen, is
    authoritative under the exception.
  - An authoritative `registry_snapshot` resets the recipient cursor to
    `expected_next = snapshot.server_seq + 1`, even across a gap. Backlog items
    are freshly dispatched with new contiguous numbers after the snapshot, and
    never replayed with numbers from before it.
- **Heartbeat.** WS ping and pong follow each platform's conventions, and the
  DO may hibernate. The signaling budgets (§6.4) absorb a cold wake.

## 5. Signed account state

### 5.1 Signature envelope

Every DO→device message that asserts account state is wrapped:

```jsonc
{
  "type": "signed",
  "key_id": "…",
  "payload": { "type": "registry_delta", … },
  "sig_hex": "…"     // Ed25519(account key, SHA-256(canonical(payload)))
}
```

Devices MUST verify `key_id` against the pin (§2.2 lockout on mismatch),
re-canonicalize `payload`, and verify the signature. On failure they drop the
message, count it, and never act on it.

**Enveloped types:**

- `registry_snapshot`, `registry_delta`, `tombstone`.
- `connect_offer`, and `connect_accepted`, which asserts candidate state.
- `device_joined`, and `device_joined_receipt`, which asserts backlog delivery
  state.
- `resync_required`, which asserts backlog validity. An unsigned resync would
  let a man in the middle force clients into snapshot churn.
- `epoch_push`, which asserts that the service verified the account JWS it
  carries (§6.4.1).
- `device_approval_pending`, `device_approval_resolved`,
  `device_removal_pending`, `device_removal_resolved`, `device_merge_pending`
  and `device_merge_resolved`, which assert current operation state (§5.7).
- `account_deletion_pending` and `account_deletion_resolved`, which assert the
  state of a requested account deletion (§5.8).

The `hub_descriptor` (§6.4.2), read only by ck-bus, uses the same signed
envelope; callosum never verifies or forwards it.

**Plain types** make no account-state assertion: `hello_challenge`,
`relay_grant`, `refusal` and pongs. A grant needs no signature for integrity,
because it is usable only with the device's own PoP, and a forged grant fails
at the relay.

### 5.2 Registry

A registry entry holds the device's pubkey, name, platform, candidates (with
kind, addr, generation, observed_at_ms and expires_at_ms), last_seen_ms and
online, plus `ed25519_pubkey_hex`, `reenrolled_after_tombstone` and
`capabilities`. §13a gives the exact field set. Rules:

- `capabilities` is an optional array of at most 8 strings. Every token
  MUST match `^[a-z][a-z0-9-]{0,31}$` (1–32 ASCII bytes). Tokens MUST be
  unique and sorted ascending by byte order. Receivers MUST refuse a
  non-array, non-string element, malformed token, duplicate, unsorted list,
  or list over the limit; they MUST NOT sort, deduplicate, or normalize it.
  Absence means `[]`. Readers MUST accept unknown well-formed tokens and
  ignore their meaning rather than refuse the row.
- `fed-serve` means the device runs a fed-wire listener that accepts paired
  dials. Like `platform`, capabilities are advisory routing hints attested by
  the service, never admission or trust gates. They do not prove
  reachability or a peer's identity. A dialing phone still pins the serving
  peer's static X25519 transport key at pairing and authenticates the
  transport against that pin; a capability cannot replace pairing or widen
  trust.
- **Deployment order:** deploy readers (callosum and the phone client) before
  the service emits `capabilities` in any row, including snapshots, deltas
  and join notifications. Older strict row readers refuse the new field.
  Clients send capabilities at enrollment or through §3.5 only after the
  service supports them. Absence remains valid throughout the rollout.
  Callosum announces `fed-serve` at enrollment and reconciles it on each
  control-WS connect.
- Public candidates come only from the device itself: the service stores each
  entry of the device's `public_candidates` as `self_reported`, after address
  validation and normalization, and never overwrites one (§5.6). The only
  candidate the service creates is the `relay` candidate, marked `observed`.
- A device's writes touch only its own row (R6). The updating device receives
  its canonical self-row immediately. Fan-out to peers is coalesced to at most
  one `registry_delta` per device per 10 s window: later updates replace the
  pending one in place, and the window flushes at its end.
- `generation` (a decimal string) increments with each accepted candidate-set
  write; §5.6 has the exception. Deltas carry the full new candidate set.
  Within an account the `generation` of a device's addresses only grows, also when
  the device leaves and enrolls again with the same key. It isn't comparable
  between accounts.
- The device cap is 50 per account (`enroll_limit`, §3.6). Registry reads exist only
  as signed snapshots and deltas over the WS.

### 5.3 `registry_delta` / `device_joined`

A delta is `{device (full row), change}`, where `change` is one of `"added"`,
`"removed"`, `"updated"`, `"online"`, `"offline"`. Removal deltas accompany
the tombstone and never replace it. `device_joined` is emitted on every new
enrollment and retained in the backlog (§5.5). Clients MUST surface it as a
notice that cannot be dismissed until it is acknowledged (the
`ck callosum devices` banner and `ck callosum devices ack <fp>`). A person who
pairs the device with this client, or approves this enrollment on it, has
answered the notice, so the client acknowledges it without showing it. An
approval on another device is no such answer.

**A peer that comes online.** When a peer's row turns from `online: false` to
`online: true`, in a delta with any `change` or in the next snapshot, a client
that waits between two failed attempts to reach that peer SHOULD end the wait
and dial at once. A delta with `change: "online"` does the same even if the
client holds the row as online already: a restart of the service breaks all
connections without an `"offline"`. If the dial fails, the waits start again
from the shortest. This is only a hint to dial: it never decides admission or
trust, and it doesn't disturb an open session or a dial that is already running.

**Join acknowledgement.** Every `device_joined` carries a stable
`join_event_id`: a ULID minted once per enrollment event. A re-enrollment of the
same pubkey mints a new id, so the fingerprint alone is never the ack key. The
client acks with `device_joined_ack {type, seq, join_event_id}`. A replayed
backlog row stored before `join_event_id` existed can arrive without one. It can
be neither stored nor acknowledged, so the client drops that frame (consuming
its `server_seq`), logs it once per device, and keeps the session rather than
closing into a loop of reconnect and replay. Semantics:

- Idempotence lives in the backlog mutation, not in the receipt bytes. Every
  syntactically valid ack with a fresh transport `seq` gets a freshly
  dispatched `device_joined_receipt {type, server_seq, join_event_id}` through
  the §4 dispatcher, at the next `server_seq`. A cached or replayed receipt is
  never sent: a cursor reset by a snapshot would reject it as a regression and
  wedge the client's outbox permanently. Replaying the same transport frame
  (`seq ≤ last_seen`) still closes `4008`.
- Authority (§8.2): an ack may mutate only delivery rows addressed to the
  proven sender; the key is (proven recipient, join_event_id). Unknown or
  already-acked ids are recipient-scoped no-ops that return the same
  indistinguishable success receipt. No existence bit leaks: probing another
  device's `join_event_id` is a no-op with a success receipt and can never
  mutate another recipient's row.
- The client's durable ack outbox clears a row only on a receipt for that
  `join_event_id`. A CLI ack addressed by fingerprint acks all pending join
  events for that fingerprint; the client maps the fingerprint to its pending
  `join_event_id`s.

### 5.4 Tombstones

`{type:"tombstone", x25519_pubkey_hex, enrollment_id, generation,
issued_at_ms}` is signed. On receipt a device MUST:

- persist it locally, append-only, keyed by pubkey and generation, so it
  survives restart and outlives registry state;
- close live Noise sessions to that pubkey;
- refuse future handshakes from it, even over a static profile `addr`;
- invalidate outstanding relay grants toward it.

On the `GET /v1/ws` upgrade a reader can send
`CK-Rendezvous-Accept: tombstone-self-v1`. Only on that connection, a
`tombstone` may also carry `self`: `true` if the device removed itself,
`false` if it was removed elsewhere. Omission means unknown, including for
records made before the service knew the distinction. This optional boolean
is not a nullable field. It describes the removal; it changes neither the
revocation nor its identity. Never infer the answer from a missing device in
a snapshot. The service sends the tombstone as soon as the removal is decided
(`retiring`), without waiting for delivery to finish (`removed`). It applies
the connection's choice to backlog replay too. Without the header it omits
`self` even if an earlier connection accepted it.

The ack is `tombstone_ack {seq, x25519_pubkey_hex, generation}`, scoped to the
acking device. A device also acks a tombstone it refuses to store permanently,
and keeps the refusal in force. That covers a different payload
(`enrollment_id`, `supersession_generation` or `issued_at_ms`) for a pubkey and
generation it already holds, where it keeps the first stored record, and a
tombstone that fails local validation. It withholds the ack after a storage
failure it will retry. A redelivery in a new envelope does not change the
stored removal identity.

A computer control connection opts in with the `tombstone-self-v1` token in
`CK-Rendezvous-Accept` on its `/v1/ws` upgrade. For a live or replayed
tombstone, the service may then include boolean `self` in the signed payload:
`true` means the target device requested its own removal, `false` means another
device requested it. An omitted member means unknown, including on an opted-in
connection when the service has no origin for that removal. `null` is invalid.
The signature covers the member when present (§5.1); the token does not change
the tombstone acknowledgement or the removal identity. An exact replay can add
an origin to the removal of that key and enrollment under that account; a replay
without `self` does not erase it. Conflicting verified values leave the origin
unknown for that removal. See `test-vectors/tombstone-self-v1/` for the service's
signed frames.

### 5.5 Backlog retention and compaction

**Retention.** Delivery state is kept per recipient. Each backlog item
(tombstone, `device_joined`) is retained until the recipient acks it or for
**90 days**, whichever comes first. The minimum retention is 30 days, so 90
days leaves headroom.
Delivery rows for `device_joined` are keyed by `join_event_id` (§5.3). Unacked
join notices share the tombstone eviction protection: they are evicted only by
the 90-day rule, never by quota pressure.

**Compaction.** Acknowledged tombstones compact to the highest generation per
pubkey. The tombstone fact is permanent in the device-record table; only backlog
delivery rows compact. A device offline for more than 90 days MUST, on its next
hello, receive `resync_required` instead of a backlog. It re-fetches the full
signed snapshot and MUST treat any live session to a pubkey absent from it as
tombstoned-equivalent (close, refuse) until that pubkey is discovered again.
Callosum does this for every snapshot and every `removed` delta, and stores the
answer with the device's trust, so it holds across restarts and account changes.
It covers a paired device that this account named last. A device that no account
has named, or that another account named last, is left alone, and so is one whose
row didn't fit the caps. Its open session isn't closed, either. The pairing stays: a row under the same enrollment
restores the trust, and a new enrollment needs a new pairing (§13a).
The account backlog quota is 10k rows. Hitting it evicts the oldest acked rows
first, never unacked tombstones. Unacked tombstones are evicted only by the
90-day rule, which then forces resync semantics.

**Saturation.** The eviction protections above are the rule in normal
operation. The admission ladder below is the sole exception path, and it is
atomic. Admission precedes mutation, and each admission runs the ladder
atomically with the mutation it admits.

- **Enroll or re-enroll** (needs a protected `device_joined` fan-out): evict
  acknowledged rows, oldest first. If the fan-out still cannot fit, reject
  atomically with a typed error, HTTP 429 with body
  `{"error":"backlog_capacity"}`. The device set does not change and no partial
  fan-out persists. Enrollment never evicts unacked rows. The admission count
  includes join-evidence rows (below), so an account cannot create unbounded
  join obligations by cycling enroll and revoke.
- **Tombstone** (never rejected at admission, because revocation is the
  defensive action): evict acknowledged rows first. Then demote the oldest
  unacked `device_joined` delivery rows to join-evidence rows (below). This is
  demotion, not loss: the notice obligation survives in the sidecar. Only
  beyond the design envelope, with more than 10k unacked revocations, evict
  the oldest unacked tombstone rows. The ladder is total: every admission
  fits, fits after demotion or eviction, or (enrollment only) is rejected with
  a typed error. Resync markers are stamped only by the unacked-tombstone arm.
  Join notices need no marker, because their evidence rows redeliver the
  original notice. A revoked or re-enrolled device's join notice cannot be
  recovered from any snapshot, which is exactly why the sidecar exists.
- **Join evidence.** Eviction must not destroy an obligation that can still
  be acked. Demoting an unacked join keeps a durable row {recipient,
  join_event_id, device: the full original registry row as carried by the
  original `device_joined`, issued_at_ms} in a sidecar outside the 10k backlog
  quota. The sidecar is bounded: demotion converts an already-admitted
  obligation and never creates one, only enrollment increases the count,
  enrollment admission counts evidence rows, and the 90-day rule applies to
  evidence rows too. Evidence rows stay ackable (`device_joined_ack` by
  `join_event_id`; the ack deletes the row). After every session barrier they
  are rematerialized as the original `device_joined`: original
  `join_event_id`, original device payload, fresh `server_seq` and fresh
  signature at dispatch. A rematerialized historical `device_joined` is notice
  evidence only. It MUST NOT overwrite registry truth from the barrier
  snapshot or deltas: it neither resurrects a revoked device nor overwrites a
  same-pubkey re-enrollment's current row. Clients surface the notice and take
  device state only from snapshot and delta reconciliation. This closes the
  hole of enrolling, acting and then revoking to hide the join. A snapshot
  cannot carry the notice, because the revoked device is absent from it and a
  same-pubkey re-enrollment is not new to the recipient. The §5.3 obligation
  that cannot be dismissed therefore rides on the rematerialized
  `device_joined` itself, and revocation never erases the evidence that a
  device joined.
- Eviction of an unacked tombstone (the arm beyond the envelope only) stamps
  the evicted row's recipient with a durable resync generation marker. At that
  device's next hello it receives `resync_required` semantics (the full
  snapshot as authoritative truth) regardless of backlog age. Revocation truth
  is preserved by reconciling against authoritative absence: a pubkey absent
  from the snapshot is tombstoned-equivalent. Only push delivery degrades.

### 5.6 `candidate_update` (device→DO)

**Sending candidates is optional per device, and a device that never sends one
is conforming.** Publication is what makes a device diallable. A client that
only ever dials has nothing to publish and correctly publishes nothing. The
phone client is exactly that and sends no `candidate_update` at all. Its address
changes with every network it joins, it is unreachable from outside its NAT,
and on cellular it has no useful LAN address, so a published value would be
stale within hours and useful to nobody.

This is stated because the absence looks like a defect from the service side.
A registry row carrying only the DO-minted `relay` candidate looks like a
device that failed to publish, but it is a device that was never going to.
**The row for a dial-only client is complete with one relay candidate.**

A device that later needs to be dialled must publish. Per-network scoping with a
short expiry belongs with that change: a mobile client's LAN address is worth
minutes rather than the 24 h this section grants a stationary one.

```jsonc
{
  "type": "candidate_update",
  "seq": "…",
  "listen_port": "7841",              // decimal string; "0" = not listening
  "lan_candidates": [ {"addr": "192.168.1.34:7841"} ],  // ≤ 16 entries
  "public_candidates": [ {"addr": "203.0.113.7:7841"} ] // ≤ 16 entries, self-reported
}
```

The DO validates LAN syntax: ip:port, private and link-local ranges only. A
public IP in `lan_candidates` is rejected `bad_request`. The DO records the
device's `public_candidates` as `self_reported`, always includes the `relay`
candidate, and assigns generation, observed_at and expires. Candidates expire
after 24 h without refresh. The DO immediately sends the signed canonical row to
the sender. If the addresses are the stored ones and less than 12 of their 24
hours have passed, the DO writes nothing: the sender still gets its row, but
`generation`, `observed_at_ms` and `expires_at_ms` stay as they were. A device
that sends its addresses again at least every 12 hours therefore never loses
them.

**The DO does not stamp an observed public candidate from the WS source IP and
`listen_port`.** `observed_ip:listen_port` is right only for a listener sitting
directly on a public address, and that host already self-reports the address.
Behind NAT the stamped row names a port nobody mapped, and because `observed`
dials first it costs every dialer a timeout. A device learns its public address
through the address echo instead. The `observed` provenance stays in the
vocabulary for the `relay` candidate and for rows written by older service
versions. Delivery to peers is coalesced per §5.2; the 10 s window never delays
the sender's self-row.

**Candidate provenance.** Every stamped candidate carries `provenance`, a
mandatory field on every candidate kind, including `relay`:

- `"observed"` is authoritative for the DO: synthesized by the DO, as with the
  always-present `relay` candidate, or a public row stamped by an older service
  version.
- `"self_reported"` comes from the device's `public_candidates` or
  `lan_candidates`, recorded with syntactic hygiene only and no reachability
  validation.

The `relay` candidate is synthesized by the DO and is therefore `"observed"`.
Provenance never affects the `lan → public → relay` dial order (§6.5); it only
orders `observed` before `self_reported` within the public class.
Self-reporting is safe by construction. The dialer's §6.5.1 hygiene bounds
where a dial goes, the per-candidate timeout of about 2 s bounds cost, and the
Noise handshake pins who must answer. A wrong or malicious self-reported
address times out or fails the handshake and can never yield a session with
the wrong peer. The same reasoning already admits self-reported LAN
addresses. Rules:

- The DO applies the §6.5.1 ranges to `public_candidates`; a private IP in
  `public_candidates` is rejected `bad_request`. That address check is the only
  reason a self-reported public candidate is refused.
- Dial order within the public class is `observed` first, then
  `self_reported` (§6.5). With no observed public rows minted, the public
  class is in practice self-reported only. A dual-stack server covers both
  address families by self-reporting each one.

### 5.7 Device approval, removal and merge control notices

These notices tell an active device about pending and resolved device
approvals (§3.6), removals and account merges. They are server-authored
account-state notices. They are not registry deltas, pending `RegistryRow`
objects, user-authored messages or approval actions.

Each of the following payloads is a **closed object**: every listed member is
required, no other member is allowed, and duplicate members are refused (§1.2).
This overrides §1.2's tolerance of unknown members in signed payloads: for these
six payloads and their embedded views, an unknown member is refused.

**A notice that a device can't read costs only that notice.** If the signature is
valid and the frame is in sequence, but the payload isn't one of the shapes below
(for example, a newer service added a member or a state), the device drops the
frame, consumes its `server_seq`, sends no receipt and keeps the session. The
service sends the notice again on each new session, so ending the session would
keep the device off the account, and a newer version of the device's program can
still read it. This applies to these notices and to those of §5.8 and §5.9, because
they decide nothing about access. Any other signed payload that can't be read ends
the session.

Devices built before 23 December 2026 end the session here, too, or at the next
frame, again on each new session. So a new member or state needs a new capability token (§5.2), and only devices
that advertise it receive it.

The `type` member is the literal in the first column. Angle-bracket view names
mean embedded JSON objects, never strings.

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

`EnrollmentView` and `RemovalView` have exactly the member sets in §3.6. In
particular, `predecessor` is null or exactly
`{device_id,approval_generation,approval_fingerprint}`. The enclosing roster selects
the predecessor device-id grammar. Neither a nested roster nor nested target keys
are allowed. X25519 is required for rendezvous targets and absent (not null) for
machine targets. Clients validate every scalar and recompute the approval
fingerprint from the full target keys, refusing mismatches; they derive the
12-digit code locally (§3.6). No notice or view contains a server-supplied code,
credential, enrollment bearer, approval signature or account-link result token.

`MergeView` describes a held link between two accounts. It is the following
closed object:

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
Logical retries retain the stable `notice_id`, operation id and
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

Unlike `device_joined`'s receipt-retired ack outbox (§5.3), notice acks have no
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
including `fed-serve`. Readers and presentation paths ship before the service emits
these payloads; the capability alone does not attest phone action-key setup.
An old reader **never receives any of these frames**: it stays active and uses
email and the CLI/list upgrade prompt, not an unknown control frame or pending
registry row. Receiving a notice never performs an approval or other action.

### 5.8 Account deletion notices

A person can ask for their account to be deleted. After a fresh sign-in the
account service waits 48 hours before it starts, and every device, computer
and security email address of the account is told, and any of them can cancel.
The account service owns the request, the wait and the erasure; its public
contract is `docs/account-deletion.md` in the CortexKit cloud repository. This
section covers only what reaches a device over the control WebSocket.

Two signed payloads tell a device about a deletion. They are closed objects
with the rules of §5.7: every listed member is required, nothing else is
allowed, `server_seq` sits inside the signed payload and consumes one number
from the recipient's contiguous cursor (§4), and the session replay of the
current unacknowledged version after the snapshot barrier is the only retry.

| Payload `type` | Exact members, including `type` |
|---|---|
| `account_deletion_pending` | `{type,notice_id,server_seq,deletion:<DeletionView>}` |
| `account_deletion_resolved` | `{type,notice_id,server_seq,deletion_id,state,state_version}` |

`DeletionView` is the closed object

```text
{deletion_id,account,state,state_version,created_at_ms,execute_after_ms,
 automatic_hold,requested_method,cancel_reason}
```

`deletion_id` and `account` are canonical ULIDs; `state_version`,
`created_at_ms` and `execute_after_ms` are canonical decimal strings, bounded
as in §3.6. `state` is `pending|cancelled|erasing|erased`; a device only ever
sees `pending` and `cancelled`. `automatic_hold` uses §3.6's nullable hold
enum. `requested_method` and `cancel_reason` are read as open strings. A
pending notice carries the view as it was at the request, so its hold and
`execute_after_ms` may not be final; the service's deletion read route gives
the current view. The resolved payload's `state` is `cancelled`. A deletion
that starts is not announced by a frame: the device meets `account_deleted`
instead (§3.3, §9).

The receipt is one more closed device→server message with §5.7's receipt rules
(ack after durable processing, idempotent per `(notice_id,state_version)`, no
client ack outbox):

| `type` | Exact members, including `type` |
|---|---|
| `account_deletion_ack` | `{type,seq,notice_id,deletion_id,state_version}` |

The service sends these payloads only to devices whose registry
`capabilities` include `account-deletion-v1`, announced through §3.5 once the
device's reader and its presentation exist. A frame enters only a capable
device's queue and never uses a `server_seq` in another device's sequence. A
device without the capability receives none of these frames; it is told
through the other channels, and its absence never holds a deletion. A notice
only informs: it never cancels or approves anything. Cancelling is a separate
request to the deletion routes.

### 5.9 Computer addition notices

Devices that announce `computer-added-v1` through §3.5 receive a signed notice
when a new computer is approved and again if that permission is cancelled.
It uses the same pinned account key, signed envelope, and `server_seq` as the
other notices. Unknown members are ignored after signature verification. A
notice lacking required fields is set aside without closing the connection or
acknowledging it.

`added-vouch-v1` says that this computer counts one added by code as confirmed by a
person. A module there can then vouch for the added computer's keys, and for those of
earlier computers towards it, so that it can read shared records while another
computer is off. A device that approves offers this way only in an account where at
least one computer has the word. The service names the workflow in
`CK-Account-Features` only to a client that sends `CK-Device-Features: add-computer`.

| `type` | Exact members, including `type` |
|---|---|
| `computer_added` | `{type,notice_id,server_seq,add}` (required members) |
| `computer_added_ack` | `{type,seq,notice_id}` |

`add` has `request_id`, `account`, `device_id`, `name`, `platform`, `network`,
`state`, `approved_at_ms`, `works_at_ms`, and `approved_by: {device_id,name}`.
`state` is `waiting`, `ready`, `joined`, `cancelled`, or `expired`. A client
acknowledges an unknown state without acting on it, and treats an unknown
network as `other`. Ids and decimal times have the same forms as in the other
approval notices; `works_at_ms` can't be before `approved_at_ms`. The service
keeps the latest notice for a request until the device acknowledges it.

On connection and when it gets this notice, a computer fetches
`GET /v1/device/statements` with its device token. The result is
`{"statements":[{"request_id","from_device_id","statement","created_at_ms"}]}`
with at most 50 entries; `statement` is unpadded base64url of the opaque
statement bundle. The bundle proves who approved, not `from_device_id` or the
notice. A `cancelled` notice ends still-waiting approvals for that request
before it is acknowledged. It doesn't undo an existing pairing. Other notices
are acknowledged without waiting for the statement fetch. If the read fails or
the computer has not stored the statement for that request yet, it tries again
after 5 seconds, 30 seconds, 2 minutes and 10 minutes (or later if asked by the
service). A cancellation or a closed control connection ends the retries.

## 6. Signaling

### 6.1 `connect_request` → `connect_offer`

The initiator A is chosen per §6.5, and **the DO enforces the initiator
rule**: a `connect_request` from the lexicographically higher pubkey of the
pair is refused `not_initiator`. A sends `{type:"connect_request", seq,
to:"<pubkey hex>", offer_nonce:"<16B hex>"}`. The DO checks the rate limits
(10 per minute per source, 30 per minute per target), that the target exists,
and that it is not tombstoned. `relay_open` has limits of its own (§6.6). It
then sends B a **signed** offer:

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

**Offline targets:** if B is offline, the offer is queued ephemerally. It is
delivered only if B's hello arrives before `expires_at_ms`, and otherwise
purged server-side. Offers are never part of the §5.5 durable backlog. The DO
enforces expiry at delivery and at accept time. Devices may display the expiry
but are never the authority.

### 6.2 Offer handling at the target

- An offer from an unverified pubkey outside an authorized pairing attempt is
  dropped quietly and counted locally.
- Otherwise the target answers `{type:"connect_accept", seq, offer_nonce,
  candidates:[…]}`. There is no `to` field: the DO resolves the offer by
  `(offer_nonce, proven sender)`, and a claimed addressee would violate R6.

A computer sends `connect_request` only to the devices that it has paired.
Asking every device of the account would use up its own limit and that of the
targets, for offers that nobody reads.

An unverified peer cannot open a regular rendezvous session. The retired
per-peer manual pairing windows cannot be created by supported clients. Phone
QR and computer pairing use the separate handshakes in fed-wire §3.6 and §3.8,
directly or over a relay pipe (§6.6).

### 6.3 Accept validation (anti-poisoning)

The DO checks that:

- `offer_nonce` matches a live, unexpired offer issued to the proven sender.
  The nonce is single-use and consumed on the first accept attempt.
- `candidates` is a subset of B's current registry row, compared as
  byte-equal canonical entries at accept time.
- The sender and the original initiator are both still enrolled and not
  tombstoned.

A violation produces a typed refusal to B and nothing to A. A valid accept
gives A a **signed** `connect_accepted {from:"<B>", candidates, offer_nonce,
issued_at_ms}`.

### 6.4 Budgets

The signaling deadline budget is at least 5 s and is separate from dialing.
The per-candidate dial timer (about 2 s) starts on `connect_accepted`. The
measured p99 cold wake of the DO, with WebSocket hibernation and eviction, is
3 ms. That is negligible against the 5 s budget and the WAN round trip that
dominates dialing, so the budget holds with a wide margin.

### 6.4.1 `epoch_push` payload (normative)

```json
{ "type": "epoch_push", "jws": "<compact JWS from the account service>", "server_seq": "<n>" }
```

The payload is account-signed like every other enveloped type. The service
stores the backlog row as `{type, jws}` and sets `server_seq` when it
dispatches the row. A delivered `epoch_push` therefore always carries the
sequence number it consumed, and the client advances its cursor as for any
other signed payload.

The JWS is issued by the CortexKit account service and carried verbatim. The
rendezvous service verifies it against the account JWKS before fan-out. A
device MUST NOT attempt signature verification, since it holds no account
JWKS; the signed rendezvous envelope is the courier's attestation. A device
parses the compact JWS payload segment for `{typ:"epoch_push", org, account,
new_epoch, reason}`, where `reason` is one of `revoked`, `compromised`,
`org_dissolved`. A `typ` other than `epoch_push`, an empty `org` or `account`,
or an unrecognized `reason` MUST be refused (fail closed), never ignored.

`new_epoch` is the one claim here that is not a decimal string. The
credential producer emits it as a JSON number, and that number is its
canonical form. A device MUST accept a non-negative integer number no
greater than 2^53 − 1 (`9007199254740991`). It SHOULD also accept a §1.2
decimal string from older emitters; both mean the same epoch. Any other value
is refused: a fraction, an exponent or any float-typed spelling (even `7.0`),
a negative number, a number above 2^53 − 1, a non-canonical decimal string,
or another JSON type. The JWS payload is the account service's JSON, not an
rdv-wire signed payload, so §1.2's no-numbers rule does not apply to it.
Refusing the producer's own number would drop a revocation and leave the
device serving, so the tolerance is deliberate and limited to this claim.

An epoch push is a membership-authority change for the receiving device's own
org, not a peer registry update. A device with no membership in the named org
treats it as a logged no-op. Receipt is never grounds to widen or reset local
trust.

### 6.4.2 `hub_descriptor` payload (normative)

The rendezvous service's per-account signer (its AccountDO) produces an
account-signed descriptor. It tells ck-bus, CortexKit's message bus on a
computer, where a CortexKit-hosted NATS hub is. It uses the usual signed
envelope `{type: "signed", key_id, payload, sig_hex}` (§5.1), with the strict
JSON and canonical-signature rules of §1.2. The payload members, shown in
order, are:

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

For any two devices on one account, verified or not, the lexicographically
lower X25519 pubkey is the sole `connect_request` initiator. This is enforced
server-side (§6.1) and client-side. The pairing window gates willingness to
answer unverified offers; it never affects initiator selection. Dial order on
accept is lan, then public, then relay, with the §6.5.1 candidate hygiene,
which the client enforces.

**Layer boundary.** Do not conflate this rule with dial permission. This rule
governs only the cloud signaling message: who may send `connect_request`
through the AccountDO. It does not govern who may dial a discovered candidate.
Dial permission depends on reachability: either side may dial a peer's public
or LAN candidate regardless of pubkey order. Only relay-pipe establishment is
reserved to the lower-key initiator, because a relay pipe is a paid resource
with exactly one opener. Safety when both sides dial directly at the same time
comes from single-session arbitration at handshake time, never from either
side holding back at dial time. When neither side publishes direct candidates
(double NAT), the lower-key side initiates the relay path.

The same holds for a phone that pairs by QR code over the relay (fed-wire §3.6):
it opens the pipe, and only if its key is the lower one. §6.5.2 makes that so for
every phone. The two devices need not be paired, only live in one account.

### 6.5.1 Candidate hygiene (normative address rules)

The dialer classifies each candidate's address by class, structurally,
never by an ad-hoc vendor denylist:

- **`public`:** accept only global unicast. A dialer MUST reject any address in
  the IANA Special-Purpose Address Registry. That registry covers every cloud
  metadata endpoint without naming any vendor: 169.254.169.254 is in
  link-local, 100.100.100.200 in 100.64.0.0/10, 192.0.0.192 in 192.0.0.0/24,
  and fd00:ec2::254 in fc00::/7. The registry is the rule; the lists below are
  the blocks callosum rejects today, and they are updated when the registry
  changes. Rejected IPv4:
  `0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
  172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.31.196.0/24,
  192.52.193.0/24, 192.88.99.0/24, 192.168.0.0/16, 192.175.48.0/24,
  198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4,
  240.0.0.0/4`. The last block also covers the limited broadcast address
  255.255.255.255. Rejected IPv6: `::/128, ::1/128, ::ffff:0:0/96,
  64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 100:0:0:1::/64, 2001::/23,
  2001:db8::/32, 2002::/16, 2620:4f:8000::/48, 3fff::/20, 5f00::/16,
  fc00::/7, fe80::/10, ff00::/8`.
- **`lan`:** accept only RFC 1918 or ULA addresses (`10.0.0.0/8,
  172.16.0.0/12, 192.168.0.0/16, fc00::/7`) that are also within the dialer's
  own observed private subnets, meaning any private IPv4 subnet or ULA prefix
  on its current interface table. Loopback, link-local and multicast are
  rejected even here. IPv4 network and broadcast addresses in those subnets
  are not dialable; /31 point-to-point and /32 host routes have neither.
  Callosum uses only this observed-subnet rule, not the optional
  routed-private extension below.
- **Tailnet CGNAT (`lan` only).** The rendezvous service accepts a `lan`
  candidate in `100.64.0.0/10` and refuses one in `public_candidates`.
  Callosum publishes such an address only from an interface that also
  carries the Tailscale unique local address (ULA) prefix
  `fd7a:115c:a1e0::/48`, so it names a tailnet address rather than a
  carrier's NAT pool. Each such address takes one of the device's `lan` slots.
- **Sharing a tailnet.** A Tailscale interface can have an address without a
  subnet around it, so the own-subnet rule above can't show that two devices
  share a tailnet. A dialer that has an address in `fd7a:115c:a1e0::/48` itself
  MAY dial a verified peer's `lan` candidates in that prefix and in
  `100.64.0.0/10`. A dialer without one MUST NOT dial either, and an own
  address in `100.64.0.0/10` alone is no evidence, because it can come from a
  carrier. Callosum and `cortexkit-fed-client` do this.
- **Unverified peer:** the `lan` class is not dialed at all, only public and
  relay. This closes the SSRF and port-scan hole: a malicious sibling device
  cannot make the dialer probe internal addresses.
- **Routed-private extension (optional, dialer-side).** A home network can
  route between two private subnets, for example the phone on 192.168.1.x and
  the computer on 192.168.3.x. The own-subnet rule above then refuses a `lan`
  candidate that is in fact reachable. A dialer MAY try such a candidate only
  when all of these conditions hold, and otherwise MUST NOT:
  1. The peer is verified. The unverified rule above stays absolute.
  2. The candidate is an RFC 1918 or ULA address from that peer's own
     self-reported `lan` rows. The address rejections above still apply.
  3. A TCP connect that answers proves nothing, because carrier middleboxes
     answer for private addresses that don't exist. The address becomes
     usable on that network path only after a completed Noise IK handshake
     under the peer's pinned static key.
  4. A failed handshake excludes the address on that path for at least
     5 minutes.
  5. The attempt never suppresses the `public` rung, and delays it by at
     most the `lan` rung's connect budget. Its handshake is charged to the
     same handshake pacer as any other direct dial. The dialer probes the
     candidates within one connect deadline and dials at most one per
     attempt, so publishing many addresses costs probes, not handshakes.

  Serving devices are not asked to filter their `lan` rows for this. A
  container or VM bridge can be a peer's only link, so publishing every
  interface is correct, and the dialer's own-subnet rule plus these
  conditions decide what is worth dialing. A serving device MUST NOT
  publish an IPv4 network or broadcast address (for prefixes /30 and
  shorter) as a candidate, since no peer can dial one.

  The client library `cortexkit-fed-client` uses this extension: once every
  `lan` and `public` address has had its turn, it probes these candidates within
  one connect deadline and does one handshake per round, under the pinned key,
  with the first that accepts, while the relay never waits for them (conditions
  3 and 5). It leaves an address whose handshake failed out for 5 minutes, or
  until the device's own networks change, which makes it another path
  (condition 4).

### 6.5.2 Serving vs dial-only devices (normative)

**A device that accepts inbound peer sessions MUST publish at least one
candidate. A device that publishes zero candidates is dial-only by contract.**

This is stated so consumers may depend on it. Without it, "zero candidates"
would only be an observation that has so far coincided with dial-only devices.
Absence on its own cannot be told apart from an enumeration failure, a refused
candidate update, or a serving device that has not yet published, and each of
those has happened in practice.

So the contract binds both directions, and the second half carries the weight:

- A serving device publishes candidates. If it cannot enumerate any, that is a
  fault it MUST surface on its health surface rather than resolve by
  publishing nothing. Silently becoming indistinguishable from a phone is the
  failure this clause exists to prevent.
- A dial-only device publishes none, and this is not a degraded state. A phone
  behind carrier NAT has no dialable endpoint to offer and is not expected to
  acquire one.

**A dial-only device's key starts with `00`.** Only the lower key may open a
relay (§6.5), and a dial-only device doesn't accept a relay for an ordinary
session. With the higher key it could never use one, and away from the home
network it could reach only a computer that is open to the internet. So:

- A phone or desktop app that creates its X25519 key MUST repeat until byte 0 of
  the 32-byte public key is `00`. The comparison of §6.5 is over those raw bytes,
  from byte 0 on. It takes 256 tries on average.
- A computer MUST NOT take a key whose byte 0 is `00`, neither its first key nor a
  replacement.
- A reader MUST NOT refuse a device because of its key's first byte: older
  devices have others. A computer that pairs a phone or app with the higher key
  logs it, because that device will have no relay.

**Consumers use `fed-serve` in `capabilities` (§5.2) to identify devices
advertising acceptance of paired fed-wire dials, and MUST NOT infer that from
`platform` or `name`.** Candidate presence describes available routes, not an
advertised listener capability. An absent capabilities field advertises no such
capability; it is not an admission or trust failure.

### 6.6 `relay_open` → `relay_grant`

The opener sends `{type:"relay_open", seq, to:"<pubkey>", nonce:"<16B hex>"}`.
It has rate limits of its own: 10 per minute per source and 30 per minute per
target. `connect_request` doesn't count against them, because somebody waits
for a relay, and address requests are background work. The DO enforces the
sender's initiator authority (the same rule as §6.5) and checks that the target
is enrolled, not tombstoned and online. An offline target is refused
`target_offline`, because relay pipes need both sides live. The DO
**initializes the RelayDO pipe record first** (§7.5), then delivers a grant to
each side:

```jsonc
{
  "type": "relay_grant",
  "server_seq": "…",
  "of_seq": "…",                        // opener's copy only: echoes relay_open.seq
  "pipe_id": "<ULID>",
  "relay_url": "wss://…/v1/pipe/<pipe_id>",
  "pipe_token": "<base64url, §7.1>",
  "side": "a" | "b",
  "peer": "<other pubkey>",
  "issued_at_ms": "…",
  "expires_at_ms": "…"                  // issued + 60s (redemption TTL)
}
```

The target's copy omits `of_seq`, because it is unsolicited.

**Who redeems.** The service doesn't check whether the two devices are paired, and
the grant doesn't say what the pipe is for. The target decides. It redeems the
grant of a device it trusts for an ordinary session, and the grant of any other
device only while a pairing that may admit that device is waiting for it: a
computer pairing (fed-wire §3.8), a remote pairing or its status (fed-wire §3.10),
or a QR pairing, for which a window must be open and unclaimed and the target's
device list must have the opener (fed-wire §3.6).
Otherwise it refuses: it never connects to the pipe and tells nobody. So an opener
that pairs MUST limit how long it waits for `relay_ready`; for a QR pairing that is
at most 15 s from the grant.

**Target redemption while connected.** A target redeems unsolicited grants
regardless of its own session health: the opener may already have lost or
abandoned the old connection while the target still sees it as healthy.
Redemption runs independently of the peer's manager serve path, so a missing
`relay_ready` cannot delay accepted TCP hellos, further grants, controls, or
activation. A completed relay leg competes with any live leg under the ordinary
duplicate-session arbitration, which does not depend on the carrier (§10); the
loser receives `fed_duplicate_session`, and an older leg on which the opener no
longer answers gives way. Session health is not a reason to refuse a grant. Callosum permits at most two pending grant redemptions per
peer, with one in-flight redemption per pipe. Excess or duplicate grants are
refused with a logged reason rather than queued. Removal, revocation and
shutdown cancel pending redemptions; dormancy keeps its original hard
reconnect deadline.

The authenticated leg's fed-wire hello also runs outside the manager, for
accepted TCP connections, relay completions and outbound dials alike. Callosum
allows four concurrent hello preparations per peer across all carriers and
sources; an excess leg is logged and closed rather than queued. The listener's
separate half-open limit bounds Noise handshakes, not these authenticated legs.
Hello deadlines and bounded refusal writes still apply. Completed hellos return
to the manager for admission and arbitration, with admission and durable
tombstones checked again because authority may have changed during the
exchange. Removal, revocation, shutdown and dormant partition cancel pending
preparations; a slow hello does not extend the dormant reconnect deadline.

A replayed `relay_open` (the same nonce within retention) is refused
`duplicate_rejected`. Grants are single-redemption (§7.2).

**Grant correlation.** The grant delivered to the opener echoes `of_seq`, the
`relay_open.seq` it answers, in the same way as `refusal.of_seq`. A client with
several outstanding opens therefore correlates each grant exactly, and a stale
grant for an open the client has abandoned is discarded instead of completing
the wrong slot. The grant delivered to the target carries no `of_seq`: it
answers no message from that device, and the target treats it as unsolicited.

## 7. Relay

### 7.1 Pipe token (normative binary layout)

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

All fields are fixed-width, so the concatenation is unambiguous. `relay_key` is
a Worker secret shared by the AccountDO and the RelayDO. Golden vectors (valid,
wrong device, wrong side, expired, bad MAC, truncated, unknown version byte)
are committed for both the TypeScript and the Rust suites.

### 7.2 Upgrade and redemption

The device opens `GET /v1/pipe/<pipe_id>` as a WS upgrade with the token. After
the upgrade, the RelayDO sends its challenge (§2.4, purpose `relay`) as the
first WS message, and the device answers with the dual PoP over the `relay`
context (§2.3). Then:

- **PoP deadline 5 s.** Without a valid PoP within it, the socket closes
  `4003` and the slot is not consumed. Pending sockets (before PoP) are
  non-exclusive: they never block redemption by the legitimate device. When
  one socket completes PoP for `(pipe_id, side)`, all other pending sockets
  for that side close `4004`. The pending cap is 8 sockets per account across
  pipes and 16 per IP; a socket over the cap is closed before the challenge.
- Token expiry is checked again at PoP success. A token valid at upgrade but
  expired by PoP closes `4003`.
- Each side is checked and consumed atomically inside the DO, which is
  single-threaded, so there is no time-of-check to time-of-use gap. A second
  redemption of a consumed side closes `4004 consumed`. A wrong device, wrong
  side or bad MAC closes `4003`.
- When both sides have redeemed, a ready barrier makes the pipe live. The
  RelayDO sends a plain `{type:"relay_ready"}` message to both authenticated
  sockets and then marks the pipe live. Each device MUST wait for
  `relay_ready` before sending its first fed-wire (Noise) binary frame.
  `relay_ready` is only an untrusted timing signal. The Noise IK handshake
  remains the sole check of peer authenticity, so an early or lying relay can
  only make Noise fail closed; it cannot forge a peer's identity. In live
  mode the relay bridges binary messages verbatim, with a 16 MiB maximum
  message size (`4009` both ways on violation).

**Flow control.** The relay provides no transport-level flow control.
Cloudflare's server-side WebSocket API, hibernatable or not, exposes no
backpressure signal: no `bufferedAmount`, no flush promise and no pressure
exception. The internal outgoing queue of workerd, the Workers runtime, is
unbounded with no documented cap. Instead, the relay enforces a mandatory hard
bound: a lifetime per-pipe byte budget for each direction.

- Every byte forwarded into a socket's outgoing queue is charged against its
  direction's budget at send, using the metering counters. The check runs
  before each message is forwarded.
- The charge is never credited back or reset for the life of the pipe. workerd
  exposes no drain signal, so "the reader consumed it" cannot be observed. Any
  windowed or resetting scheme lets a non-reader that stays under the
  per-window allowance queue without bound.
- Exceeding the budget closes both ends with `4010 pressure`.

The end-point keepalive and staleness rules do not bound this. fed-wire
staleness resets on any authenticated inbound frame, and a peer can send
keepalives forever while reading nothing, because the two directions are
independent. The 16 MiB cap bounds one message, not the total.

The consequence is explicit and accepted: a healthy, long-lived,
high-throughput pipe eventually exhausts its budget and receives `4010`. That
is capacity policy, because relay bytes are a paid resource. Both ends
reconnect with a fresh `relay_open`, and clients classify `4010` as partition,
so recovery is the normal reconnect path. The budget value is capacity policy,
with a conservative default on the order of hundreds of MiB per direction. The
bound's existence, its lifetime accounting without reset, and the `4010` close
are normative.

Supporting invariants are the 16 MiB single-message cap (`4009`), the
10-minute idle teardown (§7.3), and per-pipe DO isolation. Each pipe is its own
RelayDO instance. That isolates state and grants by namespace; it is not
claimed as a memory-failure boundary. Clients treat `4010` as a close
equivalent to partition, not as dormancy and not as a protocol violation.

### 7.3 Pipe lifecycle

- **Redeem-once grant:** each side's `pipe_token` is consumed when that
  side successfully redeems the relay grant. Grant expiry only limits
  redemption; it does not govern an already-live pipe, and there is no
  refresh or extend operation for a live pipe. Reconnecting after teardown
  means a new `relay_open`, which creates a fresh `pipe_id` and fresh grants.
- **Idle teardown:** with no binary message for `relay_idle_timeout`, the
  relay closes both ends with `4000 idle`. The timeout is fixed at
  **10 minutes** in v1. A formula such as `max(10 × keepalive, 5 min)` would
  need the keepalive cadence, which the relay cannot infer from ciphertext.
  10 minutes is 10 times the maximum fed-wire `keepalive_interval_ms` of
  60 s, so it holds for every legal cadence, including the 15 s default, and
  is above the 5-minute floor. Measurement may tune it upward; this section
  holds the constant. Do not lower it: an idle timeout under 10 times the
  keepalive cadence would tear down pipes that fed-wire still considers live
  and turn healthy sessions dormant. The relay implements the timeout with the
  DO alarm API: one alarm per pipe, re-armed on traffic, which works with
  hibernation. Callosum treats `4000` as **dormant, not partition**.
- Other closes: `4005 peer_closed` (fed-wire partition classification),
  `4001 revoked`, `4008 violation`, `4009 cap`, and `4010 pressure` (the
  §7.2 byte budget; partition classification).
- After any teardown the `pipe_id` is retired, and a later redemption closes
  `4004`. Reconnecting means a fresh `relay_open`, a new `pipe_id` and new
  grants.

### 7.4 Metering (recorded from v1, not enforced)

Per pipe, the RelayDO records `{account_id, pipe_id, devices, opened_ms,
closed_ms, warm_ms, bytes_a_to_b, bytes_b_to_a, close_code}` in its SQLite
storage. Billing aggregation is not part of v1. The counters exist so that
later billing needs no wire or DO change.

### 7.5 AccountDO ↔ RelayDO

- **Addressing:** there is one RelayDO instance per pipe,
  `RelayDO.idFromName(pipe_id)`. Before issuing grants (§6.6), the AccountDO
  initializes the pipe record with the RPC `init_pipe {pipe_id, sides:
  [{device_pubkey, token_version}, …], account_id, idle_timeout_ms}`. The
  RelayDO refuses upgrades for an uninitialized `pipe_id` (`4004`), so grants
  cannot outrun state.
- **Revocation is a push, not a poll.** Heartbeat polling does not work with
  hibernation, because pings don't wake a DO. The AccountDO keeps
  `device_pubkey → live pipe_ids`. On revoke or tombstone it sends the RPC
  `revoke_device {device_pubkey, token_version}` to each RelayDO, and pipes
  close `4001` within 5 s. As a safety net, each RelayDO re-validates both
  sides' `token_version` against the AccountDO once per **30-minute alarm**
  while a pipe is live. This is a coarse backstop for a lost RPC, not the
  primary mechanism.

## 8. Authority, rate limits, refusals

### 8.1 Refusals

`{type:"refusal", of_type, of_seq, code, message, retry_after_ms?}`
is plain and unsigned, because it carries no account state. Codes:
`rate_limited`, `target_unknown`, `target_tombstoned`, `target_offline`,
`not_initiator`, `duplicate_rejected`, `enroll_conflict`, `enroll_limit`,
`bad_request`, `internal`.

A malformed `candidate_update` is refused with `bad_request`. The same
advertisement would be refused again, so the client ends the control
session and reconnects, and repeated refusals reach its health surface.
A device may change its addresses 30 times at once, and then 120 times an
hour. A change beyond that is refused with `rate_limited`, always with
`retry_after_ms`, and the session stays open. After `rate_limited` or
`internal`, the client keeps the session and sends its current advertisement
again after `retry_after_ms`.

### 8.2 Authority table

This table makes invariant R6 (§1) executable: it lists the sender authority
the DO checks for each device message.

| message | sender authority the DO enforces |
|---|---|
| `candidate_update` | own row only (implicit: there is no target field) |
| `connect_request` | the sender is the lower pubkey of (sender, to); the target is enrolled and not tombstoned |
| `connect_accept` | an unexpired offer with this `offer_nonce` was issued to this proven sender |
| `relay_open` | as for `connect_request`, and the target is online |
| `tombstone_ack` | the acking device is the proven sender; (pubkey, generation) is in its backlog |
| `device_joined_ack` | the acking device is the proven sender; it mutates only delivery rows keyed (proven recipient, join_event_id); an unknown or already-acked id is a recipient-scoped no-op with a fresh success receipt (§5.3) |
| `hello` proofs | the §2.3 hello context; the token names the proven device |

Everything else from a device is `bad_request` or `4008`.

## 9. Close codes (control + relay WS)

| code | meaning |
|---|---|
| 1012 | the service lost its memory with something owed to this session (control; §4). The client connects again as after a lost connection |
| 4000 | idle teardown (relay; dormant, not partition) |
| 4001 | token revoked or version stale |
| 4002 | superseded by a newer session (control) |
| 4003 | auth or PoP failure, including the PoP deadline and token expiry at PoP |
| 4004 | grant side consumed, pipe retired, or pipe uninitialized |
| 4005 | peer side closed (relay) |
| 4008 | protocol violation: seq replay, authority violation, schema |
| 4009 | frame cap exceeded |
| 4010 | pressure: relay capacity policy, partition-equivalent (§7.2) |
| 4011 | the account was deleted (control and relay; §3.3, §5.8) |
| 4012 | the device sent more than 600 messages in one minute (control). The service has processed the messages up to that point, and counts anew on each connection. The client connects again as after a lost connection and sends what is still open |
| 426 (HTTP) | no common subprotocol version (control upgrade), or a retired HTTP endpoint ("Versioning") |

## 10. Companion changes to fed-wire

Rendezvous and relay carriers need three changes to fed-wire, the
device-to-device protocol. They are specified in fed-wire and summarized here.

1. `hello` gains an optional `connection_attempt_id`: 16 bytes of hex, minted
   per dial attempt. The session arbitration order below replaces any
   wall-clock or "newer" notion:
   1. A rekey replacement per fed-wire §3.5 always wins.
   2. An older session on which the peer no longer answers gives way to the
      new one (fed-wire §2.1).
   3. For two live non-rekey sessions to the same peer static where both
      carried attempt ids, both sides keep the session whose attempt id is
      lexicographically lower. This is deterministic, independent of the
      carrier, and computed identically on both ends. They close the other
      session with `bye {code:"fed_duplicate_session"}` before any re-hello
      or re-export effects.
   4. Without attempt ids, fed-wire §2.1's lower-initiator rule applies
      unchanged.

   A joiner MUST NOT emit re-hello or re-export side effects for a session it
   will close under this rule.
2. A new outer-carrier section carries fed records over WS binary messages.
   Its framing invariant is normative: exactly one fed record per WS message,
   and `ws_message_len == 4 + length_prefix_value`. Any mismatch (zero
   records, concatenation, prefix disagreement, a record split across
   messages) causes a typed framing-error close. The length prefix is kept as
   a consistency check, not as a source of the length.
3. In the fed-wire §12 close vocabulary, rdv-wire §7.3 defines the
   carrier-level close classification (dormant or partition) when the carrier
   is a relay pipe.

**`connection_attempt_id` is optional and load-bearing.** Do not confuse it
with the cursor-inert placeholder `server_seq` described in §4. Callosum mints
it only on the outbound TCP dial path and leaves it absent on inbound and
relay-redemption paths, so absence is the normal case for a peer that did not
dial. Arbitration reads it as the primary tiebreak and falls through to pubkey
order when either side lacks it. No consumer treats absence as an error. The
two optional fields therefore need opposite treatment. This one MUST keep being
emitted where it is minted: dropping it silently degrades arbitration to pubkey
order, which is correct but coarser. It MUST NOT be required, because most
sessions legitimately carry no value. An optional field without meaning and an
optional field that carries load look identical in a schema; only the consumer
tells them apart.

## 11. Threat model (per surface)

| Surface | Attacker capability | Blocked by |
|---|---|---|
| enroll | stolen JWT, no device keys | dual PoP over the enroll context (§2.3) |
| enroll | stolen JWT and the attacker's own keys | a visible rogue device (signed `device_joined`, which cannot be dismissed); the pairing ceremony gates routability (R1) |
| enroll | proof splicing across accounts, challenges or surfaces | context binding: domain, account_id and challenge_id are inside both proofs (§2.3) |
| enroll race | concurrent double enroll | atomic upsert in the DO (§3.2) |
| device token theft | token replay | PoP at every use (R4), so the token is inert |
| control WS | seq replay, authority spoofing | §4 seq rules and the §8.2 authority table, close 4008 |
| registry | candidate poisoning (own row only) | public candidate address validation, LAN syntax validation, coalescing, R5 |
| offers | fake, stale or replayed offers | signed offers, single-use nonce, server-enforced expiry at delivery and at accept |
| offers | spam to unverified devices | pairing window and rate limits |
| relay | token theft, replay or splicing | fixed binary layout, single use per side, PoP before consume with a 5 s deadline, pending caps |
| relay | a revoked device keeps its pipe | revoke push RPC within 5 s and a 30-minute alarm backstop (§7.5) |
| relay | plaintext exposure | never present (R2) |
| cloud compromise | metadata, DoS, rogue offers, wrong addresses, forced discovery lockout | R1 and R2; the §2.2 lockout (no silent re-pairing); the ceremony stays locked |
| dev deployment | open enrollment | R7 fail-closed |

## 12. Account reset (v1)

An operator initiates an account reset through a DO admin endpoint behind
Cloudflare Access. The reset tombstones every device, clears the registry and
mints a fresh account signing key and `key_id`. Devices then hit the §2.2
`account_key_mismatch` lockout by construction. They re-enter only through a
fresh login, an explicit local reset, re-enrollment and re-pairing. Nothing
re-trusts automatically. Authenticated reset certificates are a possible
future upgrade (§2.2).

## 13. Client obligations

These obligations fall on the device client (callosum), not on the rendezvous
service. The service cannot check them.

| Obligation | Specified in |
|---|---|
| Candidate hygiene at dial: address ranges, the own-subnet rule, no LAN dials to an unverified peer | §6.5.1 |
| Persisted candidates, degraded operation while the rendezvous service is down, and a status surface | Client behaviour; no wire rule |
| Pairing window, a gesture locked behind the code comparison, and join-event banners | §6.2, §5.3 |
| Local tombstone enforcement: persist, close, refuse, and override static profile addresses | §5.4 |
| Dormant state machine: `4000` means dormant, with reaper suspension and grace | §7.3, fed-wire |
| Reconciliation triggered by a reconnect before new traffic, and ledger grace counted in reachable time | fed-wire |
| WS carrier framing invariant | §10, fed-wire |
| Single-session arbitration by attempt id | §10, fed-wire |

## 13a. Message schema reference (normative)

This section lists the field sets for every rdv-v1 message. All numeric values
are decimal strings (§1.2). Every device→DO message carries `seq`, monotonic
per WS session (§4). After hello, AccountDO→device control messages carry
`server_seq` (§4), inside the signed bytes for enveloped types. Pre-auth
challenges, RelayDO messages (`relay_ready`, relay challenges) and HTTP
response payloads are outside the `server_seq` domain (§4 scope rule).

Shared **registry row**: `{x25519_pubkey_hex, ed25519_pubkey_hex, name,
platform, capabilities?:[<token>], candidates:[<candidate>], last_seen_ms, online,
reenrolled_after_tombstone}`. **Candidate**: `{kind, provenance,
addr?, generation, observed_at_ms, expires_at_ms}`. `provenance` is
mandatory on every kind (`"observed"` or `"self_reported"`). `addr` is
absent for `kind:"relay"`.

Device→DO:

| message | fields |
|---|---|
| `hello` | `{type, seq:"1", challenge_id, ed25519_sig_hex, x25519_proof_hex}` |
| `relay_hello` (to the RelayDO) | `{type, challenge_id, ed25519_sig_hex, x25519_proof_hex}` (no `seq`: the pipe is binary after PoP) |
| `candidate_update` | `{type, seq, listen_port, lan_candidates:[{addr}], public_candidates:[{addr}]}` |
| `connect_request` | `{type, seq, to, offer_nonce}` |
| `connect_accept` | `{type, seq, offer_nonce, candidates:[<candidate>]}` (no `to`; the offer is resolved by (offer_nonce, proven sender)) |
| `relay_open` | `{type, seq, to, nonce}` |
| `tombstone_ack` | `{type, seq, x25519_pubkey_hex, generation}` |
| `device_joined_ack` | `{type, seq, join_event_id}` (§5.3) |

DO→device, plain (no envelope):

| message | fields |
|---|---|
| `hello_challenge` / relay challenge | `{type, challenge_id, nonce, server_eph_x25519_pubkey, expires_at_ms}` |
| `relay_grant` | `{type, server_seq, of_seq?, pipe_id, relay_url, pipe_token, side, peer, issued_at_ms, expires_at_ms}` (`of_seq` only on the opener's copy, §6.6) |
| `relay_ready` | `{type}` (RelayDO to the pipe socket; outside the control-WS sequence domain, so it carries no `server_seq`) |
| `refusal` | `{type, server_seq, of_type, of_seq, code, message, retry_after_ms?}` |

DO→device, signed (envelope `{type:"signed", key_id, payload, sig_hex}`;
`server_seq` inside the signed `payload`):

| payload type | fields |
|---|---|
| `registry_snapshot` | `{type, server_seq, devices:[<row>]}` |
| `registry_delta` | `{type, server_seq, device:<row>, change}`, where `change` is one of `"added"`, `"removed"`, `"updated"`, `"online"`, `"offline"` |
| `connect_offer` | `{type, server_seq, from, candidates:[<candidate>], offer_nonce, snapshot_hash, issued_at_ms, expires_at_ms}` |
| `connect_accepted` | `{type, server_seq, from, candidates:[<candidate>], offer_nonce, issued_at_ms}` |
| `device_joined` | `{type, server_seq, join_event_id, device:<row>, issued_at_ms}` (§5.3) |
| `tombstone` | `{type, server_seq, x25519_pubkey_hex, enrollment_id, generation, supersession_generation?, issued_at_ms, self?}` (see §5.4) |
| `device_joined_receipt` | `{type, server_seq, join_event_id}` (§5.3; a fresh dispatch per valid ack, never cached bytes) |
| `resync_required` | `{type, server_seq}` |

**Lineage fields travel together.** `supersession_generation` is optional
on a `<row>` and on a `tombstone`. It is a canonical decimal string holding a
u64: the strict-total lineage watermark (`row_generation +
tombstone_generation`). It is distinct from a tombstone's `generation`, which
counts revocations only. It also rises, with the same `enrollment_id`, whenever a
device changes its candidates, its name or its capabilities. So a higher value
orders rows and tombstones, but doesn't mean that the device joined again; only a
new `enrollment_id` does. A `<row>` carries `supersession_generation` and a
non-empty `enrollment_id` together or neither; a row with only one of the two
is refused. A `tombstone` that carries `supersession_generation` must carry a
non-empty `enrollment_id`. A tombstone without `supersession_generation` is
permanent: no later enrollment supersedes it. Older service versions emit that
form.

## 14. Conformance checklist (v1)

An implementation of either side passes the following checks.

**Canonicalization.** The golden valid and reject vectors pass in both the
TypeScript and the Rust suites: reordered keys, duplicate keys, number literals
in signed payloads, non-NFC strings, gratuitous escapes and uppercase hex
escapes.

**Enrollment.**

- A forged dual PoP is rejected, with each half tried alone.
- Spliced proofs (wrong domain, account or challenge context) are rejected.
- A challenge is single-use: success and failure both consume it.
- An expired challenge is rejected.
- Loss of the challenge row fails closed.
- A double-enroll race has exactly one winner.
- Rotation without the old key's signature is rejected.
- A re-enrollment after a tombstone is flagged.

**Control WebSocket.**

- A forged or spliced hello PoP is rejected.
- A stale token version closes `4001`.
- A replayed `seq` closes `4008`.
- The per-session `seq` reset does not admit cross-session replay, because a
  new session needs a new hello challenge.
- A superseded session closes `4002`.
- The backlog is delivered after the device has been offline.
- Overflow past 90 days produces `resync_required` semantics.
- A subprotocol mismatch returns HTTP 426.

**Sequencing, receipts, grant correlation and the relay budget.**

- `server_seq` stays contiguous per recipient under mixed targeted and
  broadcast traffic: device B's offer does not advance device A's stream.
- A false-gap regression vector exists, and account-global numbering MUST fail
  it.
- The first frame is the snapshot barrier, even under concurrent live traffic.
- A frame at a gap is verified and then quarantined: no action is taken on it
  or on later non-snapshot frames. A verified snapshot ends the quarantine
  without a reconnect.
- A plain frame at a gap is quarantined by sequence alone.
- A regression or an exact duplicate is dropped and counted.
- Different bytes at an already-seen n are dropped and the socket is closed,
  as a signing-authority violation.
- An invalid signature never advances the cursor.
- A service that lost its memory with a message assigned, waiting or being
  signed, or with a newer device list than the client was told, closes the
  session with `1012`. It never sends a gap or different bytes under one n. With
  nothing owed, the session stays open.
- A duplicate n followed by a valid n+1 is accepted.
- n+1 is never dispatched while n is pending.
- A session starts above every number that a session before it may have used,
  also after a crash and when a session used more than one block.
- Session rollover: messages bound to `of_seq`, signaling messages and receipts
  are dropped with their session. What is owed from durable state is sent anew
  after the new barrier with fresh numbers, also if it was already sent.
- A signing that completes after its session was superseded cannot dispatch.
- A no-op receipt lost at rollover is recovered by the client re-acking.
  Receipts never rematerialize.
- Evicted-join evidence: a demoted join rematerializes as the original
  `device_joined` (original `join_event_id`, fresh `server_seq`) after every
  barrier. It stays ackable. It survives the joined device's revocation and a
  same-pubkey re-enrollment (distinct `join_event_id`s). It counts against
  enrollment admission, so cycling enroll and revoke cannot create unbounded
  obligations.
- The enrollment HTTP snapshot is cursor-inert.
- Backlog re-dispatch after the snapshot carries fresh contiguous numbers.
- Lost-receipt recovery: when an ack's receipt is lost and a snapshot resets
  the cursor, a duplicate logical ack yields a fresh receipt at the next
  `server_seq`. A replay of cached bytes MUST fail this vector.
- No-op acks (unknown id, already-acked id) each yield a fresh receipt of the
  same shape.
- A replay of the same transport frame `seq` still closes `4008`.
- An ack from one recipient cannot mutate another recipient's delivery row:
  it is a no-op with a success receipt and leaks no existence bit.
- Backlog saturation ladder: enrollment is rejected with the typed HTTP 429
  `backlog_capacity` when protected capacity is exhausted. A tombstone is
  admitted by demoting the oldest unacked joins to evidence rows; the notice
  obligation survives, and acking a demoted `join_event_id` deletes its
  evidence row. Saturation by tombstones alone admits by evicting the oldest
  unacked tombstone. Only that unacked-tombstone arm stamps the evicted
  recipient's durable resync marker: its next hello gets an authoritative
  snapshot, and absence from it is tombstoned-equivalent.
- A rematerialized historical `device_joined` never overwrites registry truth.
  It neither resurrects a revoked device nor replaces a same-pubkey
  re-enrollment's current row. The vector replays it after a revoke and after a
  re-enroll: registry state is unchanged and the notice is surfaced.
- An ack keyed by `join_event_id` distinguishes two enrollments with the same
  fingerprint.
- Two out-of-order opener grants correlate exactly by `of_seq`. A grant with an
  unknown or stale `of_seq` is discarded. The target's grant carries no
  `of_seq` and stays unsolicited.
- Relay budget: a peer that keeps sending keepalives but never reads reaches
  the lifetime per-direction byte budget, and both ends close `4010`. The
  keepalive and staleness argument MUST fail to bound this vector. A
  non-reader that stays under any per-window rate still reaches the lifetime
  budget, and a windowed or resetting scheme MUST fail this vector.
- The client classifies `4010` as partition and `4000` as dormant.

**Signing.**

- Every enveloped type verifies.
- A bad signature or wrong `key_id` is dropped and triggers the lockout
  semantics: no action, a loud surface, no automatic re-pairing.
- A non-canonical payload is rejected in both languages.

**Registry.**

- A device-supplied `public` candidate is stored as `self_reported`, never
  overwritten.
- A public-range LAN candidate is rejected.
- A write to a foreign row closes `4008`.
- The coalescing window holds.
- `generation` is monotonic.
- The sender receives its own canonical row, candidates included, through its
  own delta.

**Signaling.**

- The initiator rule is enforced server-side: a `connect_request` from the
  higher pubkey is refused `not_initiator`.
- Offer expiry is enforced at delivery and at accept.
- A queued offer is purged at expiry and is never in the durable backlog.
- An accept from a device that is not the addressee is rejected.
- Accept candidates must be a subset of the sender's row.
- `offer_nonce` is single-use.
- The `connect_accepted` signature verifies.
- Rate limits produce typed refusals.

**Relay.**

- Token vectors pass: valid, wrong device, wrong side, expired, bad MAC,
  truncated and unknown version.
- The PoP deadline closes `4003` without consuming the side.
- A pending socket never blocks the legitimate redemption.
- PoP success closes the other pending sockets.
- An uninitialized `pipe_id` closes `4004`.
- Bridging is byte-exact in both directions.
- The 16 MiB cap closes `4009`.
- There is no transport backpressure promise: a `4010` pressure close is
  handled as partition.
- Idle closes `4000`, retires the pipe and is driven by an alarm, so it works
  with hibernation.
- A revoke push closes the pipe within 5 s.
- The 30-minute backstop catches a dropped RPC.
- A metering row is written on every close.

**fed-wire companion changes (§10).**

- The arbitration precedence (rekey, then lower attempt id, then lower
  initiator) is table-tested.
- An attempt-id double win yields exactly one session and no `bye` on the
  survivor.
- WS framing negative vectors close with a typed error.

## Appendix A. Revision history

| Revision | Change |
|---|---|
| r1 | First version: enrollment with a dual proof of possession, the control WebSocket, signed account state, signaling and relay pipes. |
| r2 | Bound every proof to a purpose-tagged context (§2.3), made the canonical form free of floating-point numbers (§1.2), fixed the binary pipe-token layout (§7.1), made relay revocation a push (§7.5), and added the authority table (§8.2), candidate provenance (§5.6), candidate hygiene (§6.5.1), the `relay_ready` barrier (§7.2) and the message schema reference (§13a). |
| r3 | Made `server_seq` contiguous per recipient behind a durable dispatch queue, a snapshot barrier and generation fencing (§4), added `join_event_id`, `device_joined_ack` and its receipt (§5.3), the backlog saturation ladder and join evidence (§5.5) and the opener's `of_seq` on `relay_grant` (§6.6), and replaced the relay's "slow reader throttles writer" promise, which the hosting platform cannot provide, with a lifetime per-direction byte budget and close `4010` (§7.2). |
| r3, later amendments | Added, without a revision bump: the pairing-window lifecycle (§6.2); the boundary between the signaling initiator and dial permission (§6.5); the `epoch_push` payload (§6.4.1), which always carried `server_seq` although an earlier text said it did not; the list of frame kinds that consume `server_seq` and the 2^53 − 1 bound on `seq` and `server_seq` (§4); the optional `push_seal_pubkey_hex` and `capabilities` members of the enroll context (§2.3); the retirement of the placeholder `server_seq` in the enrollment reply (§4); the note on `connection_attempt_id` (§10); dial-only devices (§5.6) and the serving contract (§6.5.2); unknown-field tolerance in signed payloads except rows and tombstones (§1.2) and the strict whitespace and `__proto__` rules (§1.2); the end of observed public candidates (§5.6); the routed-private and tailnet extensions (§6.5.1); device-token renewal (§3.3); relay redemption and hello preparation off the serve path (§6.6); registry `capabilities`, `fed-serve` and the capabilities update route (§3.5, §5.2); acks for refused tombstones (§5.4); and device approval with its control notices (§3.6, §5.7). |
| r4 | Added the account-signed `hub_descriptor` that ck-bus reads (§6.4.2). |
| r5 | Added account deletion: its two control notices and receipt behind the `account-deletion-v1` capability (§5.8), the `account_deleted` refusal on the control upgrade and renewal with the client's account-deleted state (§3.3), and close `4011` (§9). |
| r6 | A dial-only device creates its X25519 key with byte 0 `00`, and a computer never does, so that a phone or app is always the side that may open a relay (§6.5.2). No message changed. |
| r6, later amendments | A notice of §5.7 or §5.8 that a device can't read costs only that notice, not the session (§5.7). The body of the HTTP 426 on the control upgrade, and HTTP 426 `client_too_old` for retired HTTP endpoints ("Versioning"). Who redeems the grant of a device that isn't paired, now also for a QR pairing (§6.5, §6.6). A device name is composed (NFC) before it is sent (§3.1). A key is live in one account at a time; a second one gets the new code `enrolled_elsewhere` (§3.2). A full account refuses a device with 409 `enroll_limit` or, for a computer pair, `key_limit` (§3.6). `relay_open` got rate limits of its own (§6.6), and a computer sends `connect_request` only to paired devices (§6.2). |
| r7 | The service proves an account's signing key at the enrollment: `account_key_certificate` behind the header `CK-Account-Key: 1`, and the client's checks (§2.2, §3.3). |
| r7, later amendments | The capability `approval-rows-v1`, and the rule that new values in the lists of joins and removals go only to programs that announced a capability for them (§3.6). The route with which a device changes its name, which computers already used (§3.5.1). |
| r7, device copy | Optional `CK-Device-Copy` on enrollment, renewal, pair challenge and control upgrade; same-key replacement refusals and local sign-out (§3.3, §4). |
| r7, dispatch in memory | §4 states what a client may rely on instead of how the service stores its queue. The queue of a session may live in memory. A service that lost it with something owed closes the session with `1012`, and `server_seq` may jump between sessions. No message changed, and a client of any earlier revision copes with both. |
| r7, one name once | The service numbers the name of a device if another live device of the account has it, when it joins (§3.1) and when it is renamed (§3.5.1, with the header `CK-Device-Name`), and a device that signs in again keeps the name in the list. No message changed. |
