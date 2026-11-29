# push-wire — the CortexKit notification delivery surface (v1 draft)

**Status:** r16 — submit contract replacement BUILT, deployment pending; the
previous contract was deployed but not yet exercised by a producer. Every
requirement here is stated in the present tense because that is how a
specification reads, so the build state is given per section rather than
inferred. Live state below was verified against production on 2026-08-16 by
probing the live origin. The new submit contract is verified locally, not deployed:

| section | state |
| --- | --- |
| §3.1 registration, §3.1a fingerprint refusal, §3.1b same-account lookup, §3.1c route table | **LIVE** — `POST /v1/push/route` and `GET /v1/push/device/:x25519_pubkey_hex` return 401 unauthenticated (control: an absent route returns 404) |
| §3.1a's exit: re-enrollment clears the fence and stale fingerprint | **LIVE** |
| §3.2 route death | **LIVE** — routes are deleted inside the device-revocation transaction |
| §3.3 restoration | **LIVE** on this side (re-enable on matching re-registration); the device half — republish on launch, foreground and token-refresh — is the client's, and shipped |
| §4 submit | **BUILT, rollout pending** — replaces the previously live request contract with kinds, fixed alert text, silent pushes, collapse id, interruption level and separate 120/hour budgets. Endpoint and response classifier (`push-submit-outcome.ts`) remain in place. |
| §5 gating | **LIVE** — sender authority is account-scoped by construction: the storage instance is derived from the authenticated token's account and the sender must be a current device within it |
| §6 content rules | NOT this surface's to enforce, by design (§2) — they are keepable only at composition and consumption |
| §7 threat model | not a build item |
| enrollment-time storage of the sealing key | **LIVE**, described in `rdv-wire.md` rather than here |

**Deployed is not exercised.** No producer sends through this surface yet, so
every path above is proven by tests and by unauthenticated probes rather than by
traffic. The first real send is still the first real evidence.

**This header was wrong for four days in the dangerous direction** — it claimed
§4 was "not built — no endpoint, no platform call, no response classification"
after all three had shipped, and asserted a production 404 that was by then a
401. A reader would have rebuilt what already existed. Recorded because the
failure is generic: a per-section build table is written once, at the moment of
maximum knowledge, and is never wrong until it is — and nothing in the repository
fails when it drifts. Re-probe before trusting it.

This is stated first, and in these words, because a mechanism described in
enough detail to reason about is indistinguishable in a summary from one that
exists — detail reads as existence. A reader who lands mid-document has no
other signal: the requirements are written exactly as they will be written once
they ship.

Companion to `rdv-wire.md`; runs on the same rendezvous worker and shares its
identity material, authority model, and refusal shapes.

**Companion documents.** The *payload* format is specified separately in
`subconscious:docs/specs/push-sealed-payload.md`, and this document deliberately
does not restate it. The two halves are owned by different parties because they
are enforced by different parties: the payload is opaque here by construction,
so nothing in it is checkable at this surface.

---

## 1. What this surface is for

A device holding an unanswered question should learn about it without polling.
That is the whole feature.

**It matters more than it looks, because of who consumes it.** The phone client is
a deliberately lazy peer: it has no standing control connection, and on a home
network it connects to its daemon directly and opens no cloud connection at all.
So this endpoint is not an accelerant on an existing channel the way it would be
for a resident daemon — **it is that device's only unsolicited channel from the
cloud plane**. Anything the cloud ever needs to tell a phone has exactly one
route, and this is it.

That fact is load-bearing in the other direction too, and is recorded here so a
future reader does not weaken it by accident: the laziness is safe *only* because
revocation is enforced server-side and unconditionally, at every dial, from the
serving daemon's own durable tombstone store. **A revoked device learning of its
revocation is a courtesy, not a control.** If enforcement ever moved to trusting
a peer's own view of its status, that client's design would silently become
unsafe with nothing changing in its repository.

## 2. Trust boundary

Three parties, and each holds exactly one thing:

| party | holds | cannot |
| --- | --- | --- |
| composing daemon | plaintext, recipient public key | — |
| this surface | sealed bytes, route table | read the payload |
| device | private key | — |

**HOW THE COMPOSING DAEMON OBTAINS THAT PUBLIC KEY — stated because this table
asserted it for weeks without saying, and a reader reasonably took it as solved.**
Submit requires `sealed_payload_base64`, so the SENDER seals and therefore needs
the recipient's public sealing key BEFORE composing. This surface stores that key
at enrollment (`push_seal_pubkey_hex`) and, as of this writing, EXPOSES IT NOWHERE:
`GET /v1/device/record` does not carry it, and it appears nowhere in the daemon —
not in the peer profile, not in the federation catalog. The gap was found by
checking rather than by a failed build.

- **v1, in use today:** operator configuration. The producer's config carries a
  fixture device (platform token + sealing public key), pasted by hand. Livable
  ONLY because staleness is DETECTABLE rather than silent: a key that has rotated
  makes `POST /v1/push/route` return `delivery_disabled` with
  `disabled_reason: "key_mismatch"` (§3.1a), so a producer can pre-flight the
  route when a send does not open on the device.
- **The durable fix, agreed and not yet built:** a SAME-ACCOUNT authenticated read
  route on this surface, returning the stored key for a device in the caller's own
  account. It matches where the key already lives and needs no wire change. Build
  it when a consumer is ready, not before.
- **Explicitly rejected: carrying the key as a federation wire field.** It rotates
  on a lifecycle independent of fed sessions, so a wire field couples two
  lifetimes that a device registry separates cleanly.
- **Also rejected: a CROSS-account lookup.** Every route here derives its storage
  from the authenticated credential, and that partition is load-bearing. A device
  in another account is unreachable BY CONSTRUCTION, which is the partition
  working; the device holding the token can always answer for itself.

Note that a sender holding the provider credential directly may bypass this
surface altogether and deliver to the platform itself — in which case none of the
above applies, because there is no relay in that path. This surface becomes
necessary when a host that does NOT hold the provider credential needs to send.

**This surface enforces a byte cap and nothing else about payload content.** Not
a schema, not a field list, not any interpretation of the sealed bytes. That is
a design choice rather than a gap: the payload is sealed to the device, so any
check here would require the cloud to hold a key that would make the sealing
pointless.

**The one exception, stated here so §4.1 does not contradict this section:** the
leading VERSION BYTE is read, and only to select which byte cap applies. It is
not parsed, not validated against a schema, and nothing else is derived from it.

That exception needs a guard, because the byte is chosen by the SENDER and this
surface cannot verify it — the version is authenticated as associated data
INSIDE the seal, which means the DEVICE detects a lie and this surface cannot.
So a sender that declares a version with larger overhead buys itself more
accepted bytes. **Therefore an unknown version byte MUST be refused, naming the
observed value.** Reject-unknown is what bounds the lie to versions this surface
has a measured cap for; without it, the version-derived cap is a hole rather
than a refinement.

The residual is accepted and small: a sender may still declare a KNOWN version
other than its true one, buying at most the difference between two known caps.
That is bounded by the table, and closing it entirely would require parsing the
payload, which is the thing this section exists to forbid.

The consequence must be stated wherever a rule about payload *contents* appears:
**a content rule is enforceable only at composition and at consumption, never in
the middle.** Two such rules exist (§6), and both are the daemon's and the
device's to keep.

## 3. Routes

A route is `(account, device) → {platform, token}`.

### 3.1 Registration

Device-authenticated, using the same device bearer token as every other
control-plane route (`rdv-wire.md` §2). Registration is **idempotent**: repeat
registration of an identical `(device, environment, token)` is a no-op success,
never a duplicate rejection.

**Idempotent means the row does not change — INCLUDING its timestamp.** That is
not a free choice, because §4.1a's rule reads `registered_at_ms` to decide
whether a death notice is stale. If an unchanged re-registration advanced the
timestamp, a device that merely re-launched would look newer than every death
notice and its route could never be reclaimed.

The converse constrains the UPDATE path: a registration that genuinely changes
the row MUST advance the timestamp **strictly**, even when the wall clock has
not moved or has gone backwards. A same-millisecond rotation that left the value
equal would be indistinguishable from no registration at all, which is the case
§4.1a explicitly treats as do-not-delete — safe in that direction, but it would
also mean the route can never be reclaimed after a genuine death. Take
`max(now, stored + 1)`.

**Registration MUST fire on enrollment completion, not only on app launch.** On a
fresh install the launch-triggered registration runs *before* the device
credential exists: it succeeds, it registers nothing, and it reports success —
an operation that ran, cannot have had an effect, and says so nowhere. The
resulting state is an enrolled, permitted device that receives nothing until the
next launch.

### 3.1a Registration carries a sealing-key fingerprint, and the comparison happens here

The cloud holds two values for a device, and they have OPPOSITE refresh
characteristics:

| value | written | refreshed |
| --- | --- | --- |
| platform push token | route registration | every launch and every foreground, unconditionally |
| sealing public key | enrollment ceremony | **never** |

So a stale token self-heals on the next launch, and **a stale sealing key never
does.** The device can regenerate its keypair without re-enrolling — a keychain
wipe, a reinstall, any path that resets device storage while the enrollment
record survives — after which the stored key is wrong permanently.

Sealing to a key the device no longer holds produces a notification that ARRIVES
AND NEVER OPENS. Nothing errors: the submission succeeds, the platform accepts
it, the device displays its pre-decrypt placeholder, and the failure is
indistinguishable at every layer from several unrelated causes.

**Therefore registration MUST carry a fingerprint of the sealing key the device
currently holds, and a mismatch MUST be refused loudly rather than repaired
silently.**

**Three things must exist before that MUST is implementable, and shipping the
refusal without them converts a silent failure into a permanent one:**

1. **A server-side read of the stored sealing key.** The authenticated
   `GET /v1/push/device/:x25519_pubkey_hex` route below returns it only when
   the target is in the caller's account and has a deliverable route. The
   registration handler reads the column directly, but a composing sender needs
   the read before it can seal anything.
2. **A distinct, client-actionable refusal** (`key_mismatch`, §4.1a) that names
   re-enrollment as the repair. Without it the device sees a generic failure and
   retries forever, and a refusal that cannot be acted on is indistinguishable
   from an outage.
3. **A resolution for the fact that the push token self-heals ONLY by riding
   this same call.** If the whole call is refused, the self-healing property
   dies with it — the failure stops being "loud" and becomes **loud once, then
   silent forever**.

   **The resolution is NOT to commit the token first.** That was the obvious
   escape and it is wrong twice over: it leaves a USABLE route pointing at a
   device whose stored sealing key is known-stale, so the surface would go on
   accepting submissions and producing unopenable notifications — the exact
   outcome §3.1a exists to prevent — and it makes the call partially succeed,
   which contradicts §4.1a's requirement that outcomes be distinguishable.

   **Instead: on mismatch, DISABLE DELIVERY AND RECORD THE REASON, atomically,
   in the same commit that refuses the registration.** The token may be stored;
   what must not survive is a route that submit will treat as deliverable.
   Submit then refuses `key_mismatch` by reading that durable flag (§4.1a), and
   the flag clears only on re-enrollment. Nothing is half-applied: the call
   refuses, delivery is off, and both halves land together.

The third precondition is the one that would have been missed, and the first
repair for it is worse than the problem: refusing the call is the obvious reading
of "refuse loudly", and the obvious fix for THAT is to save the token anyway —
which quietly restores the undeliverable path.

**The shipped exit clears the fence and the STALE EVIDENCE together.**
Re-enrollment writes a new sealing key and, in that same transaction, sets
`delivery_disabled = 0`, clears `disabled_reason`, and sets the recorded
fingerprint to `NULL`. The old platform token may remain for a later refresh,
but it no longer carries evidence that it matches the new sealing key. A route
cannot be deliverable again until registration supplies a matching fingerprint;
clearing the flag alone would re-enable delivery against unchecked evidence.

**The FIRST verification is better placed at ENROLLMENT, and better performed
by possession than by comparison.** At enrollment both halves exist at the same
moment: the device holds its keypair and the server is writing its copy. A
device that seals a probe payload to its own key and opens it again proves it
HOLDS the secret, where comparing stored hex proves only that two renderings of
a value agree — a wrong-but-well-formed key passes the comparison and fails the
round trip. Possession is the stronger check and it needs no read path at all.

That demotes the stored-key read from a prerequisite to a convenience: it is
needed for PERIODIC re-verification, not for the initial one. Which is worth
stating because the read path is the expensive part and the initial check is the
one that matters for a device that never diverges.

**The enrollment check also fails closed in a way a submit-time check cannot,
and this is the stronger argument for its placement.** At enrollment both halves
are present in one exchange, so a mismatch is unambiguous AND the device is
still in the conversation to be told about it. At submit, a mismatch is
discovered by a service the device is not talking to, and the only available
action is to not send — which reaches the user as a notification that silently
never arrives, indistinguishable from every other silent failure on that path.

So the two placements do not merely differ in convenience: one can REPORT and
the other can only DECLINE.

Registration-time comparison remains required for the DIVERGENCE case, and two
reasons it belongs there specifically, neither of them convenience:
1. **Registration is the only frequent path.** The self-healing operation is the
   only one that runs often enough to detect the non-self-healing one. Any check
   placed on the enrollment path runs once, at the moment both copies are
   trivially in agreement.
2. **At send time there is nothing to compare against.** The device is not in the
   conversation, so the only available detector is a failed decrypt on the user's
   phone — an observation that cannot be attributed to a cause.

**The stored key must be readable before a sender can compose.** The same-account
read below makes that prerequisite explicit and distinguishes every missing
piece from the repair that fixes it. A nullable response would merge "no target"
with "target needs re-enrollment" at the first convenience accessor, turning an
operator action into an accidental guess.

**These are two tables with two writers and two lifecycles, not one registry.**
The sealing key rides the enrollment ceremony's device record; the push token
rides the route table. Referring to them collectively as "the registry" hides
exactly the property that makes them capable of disagreeing.

### 3.1b Same-account sender address lookup

`GET /v1/push/device/:x25519_pubkey_hex` is authenticated with a device bearer
token. The worker derives the AccountDO from that token's account before looking
up the path's device public key, so the lookup cannot reveal whether a device
exists in another account. This introduces no additional authorization argument:
a current device already may submit a push to any device in its account, and the
read only supplies the addressing material required to compose that permitted
submission.

The response is a discriminated union, not a shape with nullable fields:

| response | meaning and repair |
| --- | --- |
| `{ state: "no_device" }` | The target is **not in your account**. This includes a device that exists in another account; it does **not** mean the public key is absent globally. |
| `{ state: "no_device", reason: "wrong_key_field" }` | The supplied value is the sealing key of a device in your account, not its X25519 transport key. Retry with that device's transport key. This optional field is only reported for a match inside the caller's authenticated account. |
| `{ state: "needs_reenrollment" }` | The target is in the account but has no stored `push_seal_pubkey_hex`, so it enrolled before sealing-key enrollment. Re-enroll with the key. |
| `{ state: "no_route" }` | The target has a sealing key but no deliverable route. Launch it and register a route. |
| `{ state: "no_route", reason: "delivery_fenced" }` | The target has routes, but every one is latched disabled (`delivery_disabled != 0`). A latched route survives a matching fingerprint refresh, so re-registering does not clear it; re-enroll the device instead. |

**`no_route` WITH AND WITHOUT A REASON ARE DIFFERENT STATES WITH DIFFERENT
REPAIRS, and the difference is invisible unless you look for it:**

    delivery_disabled = 1                        -> no_route + delivery_fenced
                                                    FENCED. Re-registering will not clear it.
                                                    Repair: re-enroll the device.

    seal_key_fingerprint IS NULL, disabled = 0   -> no_route, NO reason
                                                    UNPROVEN. Delivery is permitted; nothing
                                                    has attested the route matches a key.
                                                    Repair: re-register the route.

The unproven state is where a device lands **immediately after re-enrollment**,
because completing an enrollment unconditionally clears every stored route's
`seal_key_fingerprint` — a route must never keep attesting to a key the device
no longer holds. The fence lifts, the evidence does not survive.

**A client rotating its sealing key can therefore observe its own ceremony
through this route rather than inferring it:** mid-rotation reads `no_route`
with no reason, and completion flips it to `ready`. A ceremony that finishes
without re-registering leaves the device sitting in unproven indefinitely, where
every notification is sealed to a key nobody can prove is current.
| `{ state: "ready", push_seal_pubkey, routes }` | The key and every deliverable `{ environment, platform_token }` route are present. |

A route is deliverable only when `delivery_disabled = 0` and its
`seal_key_fingerprint` is non-null. The lookup returns every deliverable route,
including both sandbox and production routes, because the sender knows its
target environment. It reports stored state only: it does not test liveness,
include a freshness field, or consume a rate-limit bucket.

### 3.1c The route table

Written here rather than left to implementation, because every column below is
required by a rule stated elsewhere in this document, and a schema invented at
the keyboard would omit the ones whose absence is silent.

```sql
CREATE TABLE IF NOT EXISTS push_routes (
  device_pubkey        TEXT NOT NULL,
  environment          TEXT NOT NULL,   -- which platform issued the token
  platform_token       TEXT NOT NULL,
  registered_at_ms     TEXT NOT NULL,   -- wall clock, for the 410 rule
  registered_at_ms_int INTEGER NOT NULL,-- indexed mirror; see below
  seal_key_fingerprint TEXT, -- NULL after re-enrollment invalidates prior evidence
  delivery_disabled    INTEGER NOT NULL DEFAULT 0,
  disabled_reason      TEXT,
  PRIMARY KEY (device_pubkey, environment)
);
```

| column | required by | what its absence costs |
| --- | --- | --- |
| `environment` in the KEY | §4.1a class 3 | a token is only meaningful against its issuing environment; keyed on the token alone, the table cannot represent the case that produces `BadDeviceToken` |
| `registered_at_ms` | §4.1a's 410 rule | without it the timestamp comparison is unperformable, and every stale death notice deletes a route that is currently correct |
| `registered_at_ms_int` | this repository's own history | the string is the value of record; the integer is what an index can order. Six prior queries in this worker were rewritten to add exactly this mirror after full-table `CAST` scans showed up in production |
| `seal_key_fingerprint` | §3.1a | the comparison at registration has nothing to compare against without a stored previous value; `NULL` marks stale evidence cleared by re-enrollment |
| `delivery_disabled` + `disabled_reason` | §3.1a precondition 3, §4.1a `key_mismatch` | the mismatch refusal at submit reads this flag; with no persisted state the refusal is unreachable, which reads as coverage while being absent |

**One row per (device, environment), not per device.** A device that moves
between environments — a developer build replaced by a production one — holds a
different token in each, and both may be momentarily live. Keying on the device
alone would make each registration silently overwrite the other.

**`delivery_disabled` is set, never cleared, by this surface.** It clears only
when enrollment writes a non-null sealing key, which is the repair §3.1a names. A
surface that could clear its own fence would let a retry loop clear it.

**Clearing stale evidence is a separate REQUIRED obligation on every
re-enrollment path, and it is shipped.** Re-enrollment always invalidates every
route fingerprint, whether it persists a replacement sealing key or none: evidence
is about the old key, and the new enrollment supersedes that key regardless of what
replaced it. A non-null replacement also clears the mismatch fence; the following
matching registration supplies fresh evidence before the route can be deliverable
again.

The ordering remains deliberate: **the fence is safe to ship before its
clearing, and the clearing is NOT safe to ship before the fence.** A fence with
no exit costs one device its notifications until the exit lands and is visible
the moment anyone tries the documented repair; an exit with no fence is a
clearing path for a condition nothing can set, which is untestable and reads as
complete. Keep that ordering when evolving the surface.

**The invalidation and fence-clearing rules, stated precisely because each
clause is a decision:**

> Every re-enrollment MUST set `seal_key_fingerprint` to `NULL` for every route
> of that device, in the SAME transaction that writes the device row. Evidence is
> about a key; a new enrollment supersedes the old key regardless of what replaced
> it. When that enrollment persists a NON-NULL sealing key, it MUST ALSO clear
> `delivery_disabled` and `disabled_reason` for those routes.

1. **Fingerprint invalidation is unconditional.** An enrollment that writes NO
   sealing key leaves the device with nothing to seal to, so an old route
   fingerprint cannot remain evidence of anything. §4.1a treats that absent
   stored key as a mismatch, and `NULL` prevents submit from treating the old
   fingerprint as permission.
2. **Fence clearing is non-null only and not change-detecting.** A non-null key
   gives a mismatched route a fresh chance to prove a match. With no key,
   clearing the flag would announce a repair that did not happen and discard the
   operator-visible reason; the route remains undeliverable through its `NULL`
   fingerprint either way. A device re-enrolling with the key it already holds
   also gets that fresh chance: the fence is about disagreement between the two
   copies, not key novelty.
3. **Every route of the device, across environments.** Routes are keyed
   `(device, environment)` per §3.1c and the sealing key is per-DEVICE, so one
   mismatch disables each environment's route independently and one enrollment
   repairs all of them. Clearing only the row that tripped would leave a device
   half-repaired, with the surviving disabled row invisible until someone
   submits against that environment.
4. **Same transaction as the key write.** A fence clear that commits separately
   can land without the replacement key, re-enabling delivery against the old
   stored key — the undeliverable state the fence exists to prevent, reached by
   the mechanism meant to repair it.

**The token is NOT part of the primary key.** Re-registration with a fresh token
is an UPDATE of an existing row, so `registered_at_ms` advances and the 410 rule
sees it. Keying on the token would make every rotation insert a new row and
leave the old one behind, which is a route that no device will ever re-register
and nothing will ever delete.

### 3.2 Route death

**A route dies in the same transaction that tombstones the device.** Not
afterwards, not by a sweep, not by a cross-service call.

This is the reason the surface lives on the rendezvous worker rather than beside
the account service: revocation here is already a single durable transaction —
it consumes the mutation token, fans out the tombstone, marks the device removed,
and deletes its queued messages. Route deletion is one more statement inside a
transaction that already exists. Anywhere else it would be a cross-service call
at revocation time, and a call can time out.

> **SHIPPED:** `revokeDevice` deletes `push_routes` with the device public key
> inside its existing transaction, alongside device removal and queued-message
> disposal. The key scopes the delete to that device while removing every
> environment row. A rollback restores the routes with the rest of revocation,
> and a committed revocation cannot leave a receive-side route behind.

### 3.3 Route restoration is asymmetric with route death

Death is immediate and unilateral. **Restoration requires the device to
re-register**, which it does on every launch and every foreground, and which no
server-side action can trigger — only the device can obtain a platform token.

So a restored grant does not restore delivery until the app next runs. The window
is bounded by the app running, not by a launch, and is near zero in practice.

**"Every launch and every foreground" must be read to include the platform's own
token-refresh callback**, which fires without either. Reading the trigger list
narrowly leaves a device whose token rotated in place — it has a live app, a
valid grant, and a route pointing at a token the platform has retired, and
nothing in the launch/foreground wording says to re-register.

**A prompt to re-register is deliberately NOT specified.** It could only reach a
device that already has a connection, and such a device re-registers on its own.
Adding it would make this surface's correctness depend on a message arriving,
where today the property is unconditional: *the app re-registers whenever it
runs*. An unconditional weak rule beats a conditional strong one here, because
the conditional form invites a later reader to make the unconditional half
depend on the conditional half.

## 4. Submit

Daemon-authenticated, rate-limited, size-capped. The payload is opaque.
Only iOS delivery (APNs) exists today; Android delivery (FCM) is to come.

### 4.1 Size

**The sealed blob arrives base64-encoded, and travels onward base64-encoded.**
The payload document specifies `cks` as base64, so taking it in any other
encoding would put a conversion at this boundary — a place to corrupt bytes with
nothing gained, on a value this surface is otherwise forbidden to interpret.
Stated here because it is the one property of an opaque blob this surface must
agree on with both ends, and it was got wrong once: an implementation brief said
hex, which would have produced a re-encoding step nobody asked for.

**The size cap below is measured on the DECODED bytes**, not on the encoded
string, since base64 inflates by a third and a cap applied to the encoded form is
silently 25% stricter than the one specified.

**The cap must cover the WHOLE emitted payload, not only the sealed blob — and
now does.** Apple's documented limit is **4096 bytes over the entire uncompressed
JSON body** of an alert notification: `aps`, custom top-level keys, key names and
JSON syntax all count, so the sealed blob's own cap cannot bound it. (VoIP pushes
are allowed 5120; this surface sends alert and background pushes, not VoIP.)

A maximum-size v2 blob base64s to 2808 bytes, which leaves about 1280 of the
4096 bytes for the rest of the JSON. The fixed alert title and body use a small,
constant part of that, and producers cannot add text to it. The whole-body check remains defence in depth for future payload
versions and envelope changes.

**Two properties of the check are load-bearing:**
1. **The payload is serialized ONCE, then both measured and sent.** A size
   computed from a reconstruction can disagree with what actually travels, and
   the disagreement is invisible until the platform refuses a request this
   surface passed.
2. **Measured in UTF-8 bytes, not string length.** JavaScript string length
   counts UTF-16 code units and undercounts every non-ASCII character — the
   permissive direction, which produces a notification that silently never
   arrives.

**The platform's own refusal is classified as well** (413 `PayloadTooLarge` →
`too_large`), as defence in depth rather than as the primary bound. Reaching it
means the local cap disagreed with the platform, which is not hypothetical: the
sealed-blob cap was wrong by 15 bytes once, permissively. That refusal quotes no
cap, because ours is the number that just proved wrong.

The normative cap is **2048 bytes of plaintext, measured before sealing**, and it
is specified in the payload document rather than here.

**This surface cannot enforce the normative cap.** It sees only sealed bytes, so
its cap is necessarily a *derived* number.

**Retired version `0x01`: the former derived cap was 2097 bytes.** Overhead is **49 bytes**,
MEASURED against the shipped sealer at three plaintext sizes (1 → 50, 100 → 149,
2048 → 2097) rather than computed from the primitives on paper. It is constant
across sizes because the mode is unauthenticated-sender HPKE with a fixed-length
encapsulated key: 1 version byte + 32 encapsulated key + 16 AEAD tag = 49, with
the version byte carried as associated data rather than as additional ciphertext.

**Version `0x02`: the derived cap is 2105 bytes.** The frame is 1 version byte
(`0x02`), then an 8-byte sender key id, then the encapsulated key and
ciphertext. The plaintext cap is unchanged at 2048 bytes; the key id is the only
addition to the frame, so the overhead is 49 + 8 = 57 bytes and the cap is
2048 + 57 = 2105. A v2 frame shorter than 10 bytes cannot hold the version
byte, the key id and any encapsulated key, and is refused as too short. How v2 is
sealed is specified with the sealer in core, not here; this surface checks only
the layout above and forwards the frame unchanged. A maximum-size v2 frame
base64s to 2808 bytes.

**Version `0x01` is refused by `callosum.push_submit` as an unknown version.**
The local refusal is `fed_bad_request` with message
`params.sealed_payload_base64 has unknown version`, before any network I/O,
including at the former 2097-byte cap. The current iOS beta client already
refuses v1; the rendezvous cutover follows the local refusal.

An earlier revision of this section said 2112 and 64 bytes of overhead. That was
an estimate written before the format froze, and it was wrong in the permissive
direction — it would have accepted 15 bytes of plaintext past the normative cap,
which is exactly the direction that produces a message the platform drops rather
than one this surface refuses. **The number is only correct because it was
measured; recompute it the same way at every version bump rather than deriving
it from a primitive table.**

**Therefore this surface's cap MUST be a function of the payload version byte,
not a frozen constant.** A derived constant ages: if the payload format changes
its overhead, a frozen number is silently wrong in one direction (refusing valid
messages) or the other (accepting messages the platform will drop). The version
byte is the only input available here that can carry that change.

Over-size is **rejected, never truncated**, naming the limit and the observed
size. Truncation is not a degraded delivery: the authentication tag covers the
whole ciphertext, so a truncated blob fails to open entirely and renders as the
generic pre-decrypt placeholder — indistinguishable on a lock screen from a phone
that has not been unlocked since boot.

### 4.1a Submit MUST distinguish its refusals, and MUST NOT report success for
work it knows cannot happen

Every condition this surface can OBSERVE is a distinct, named refusal. The list
is closed and each entry names what the caller may do about it:

| condition | refusal | caller's repair |
| --- | --- | --- |
| no route for the device | `no_route` | none at this surface — the device must re-register (§3.3) |
| sealed bytes over the derived cap | `too_large`, naming the cap and the observed size | compose a smaller payload |
| unknown version byte | `unknown_version`, naming the observed value | none — this surface has no measured cap for it |
| caller not authorised for this device | `not_permitted` — **not reachable on the submit path; see below** | none |
| delivery FENCED because registration proved a key mismatch, or UNPROVEN because re-enrollment cleared stale evidence | `key_mismatch` | re-enroll when FENCED (§3.1a); re-register after re-enrollment when UNPROVEN |
| submission rate limit reached | `rate_limited`, retryable | retry later |

**FENCED and UNPROVEN deliberately share `key_mismatch`.** Both mean that the
route has no evidence authorising delivery; the device's local enrollment and
registration state already identifies whether it must re-enroll or re-register,
so separate wire codes would add no actionable information.

**Both buckets are debited or neither is.** The source bucket is consumed before
the target bucket can refuse, so a target-denied attempt would otherwise still
cost the caller one of its own tokens. Since this refusal is RETRYABLE, a client
following the documented repair would spend budget on every retry for a delivery
that never happened, and could lock itself out of targets with plenty of
headroom — penalising a client for obeying the contract. The partial debit is
rolled back with the admission transaction.

**A storage failure during admission must NOT be reported as a rate limit.** The
rollback is implemented by throwing out of the transaction, so the handler has to
tell its own denial sentinel apart from a real fault. Reporting a fault as
`rate_limited` sends a well-behaved client into a retry loop against a broken
surface, which is the same failure shape one level up: a refusal whose documented
repair cannot work.
| the platform reports the token inactive for this topic, AND the route has not been re-registered since | `no_route`, AFTER deleting the route in the same commit | the device must re-register |
| the platform rejects the token WITHOUT proving it dead | `token_rejected`, NOT retryable and NOT deleting | none automatic — see below |
| the platform failed transiently or was unreachable | `upstream_unavailable`, retryable | retry with backoff; the route is NOT deleted |
| any other platform rejection, including auth and provider-token failures, payload-too-large, and unrecognised statuses | `upstream_rejected`, naming the observed status, NOT retryable and NOT deleting | operator investigation |
| the platform call timed out or the outcome is unknown | `upstream_indeterminate`, retryable | retry; the submission may or may not have been delivered |
| this surface failed internally | `internal`, retryable, leaking nothing | retry |

**`not_permitted` is unreachable on the submit path, and that is correct
behaviour with wrong documentation.** A caller naming a device outside its
account gets `no_route`, because §5.1's scoped lookup cannot see that device at
all — there is no state in which the surface knows the target exists and refuses
it. Returning `no_route` is also the better answer: distinguishing "not your
device" from "no route" would confirm the existence of a device in another
account to a caller who cannot otherwise learn it. The refusal stays in this
table because the registration path can still produce it.

**The catch-all row is the load-bearing one and it is deliberately the DEFAULT.**
An earlier revision called this table closed. It is not closeable: the platform's
refusal set is the vendor's to change, and any response this surface has not
enumerated must land somewhere. **The only safe default is refuse-without-
deleting** — deletion requires positive evidence of death, and an unrecognised
status is not evidence of anything. A table that silently treats unknowns as
deletable unsubscribes healthy devices the first time the vendor adds a status
code.

**`upstream_indeterminate` is not a variant of failure.** A timed-out submission
may have been delivered. Reporting it as failure invites a retry that duplicates
a notification; reporting it as success claims a delivery nobody observed. It is
its own outcome and callers must treat a retry as possibly-duplicate.

#### The platform's rejections are THREE classes, not two, and the third is the dangerous one

An earlier revision of this table had only permanent-delete and transient-retry.
That is wrong, and wrong in the direction that unsubscribes healthy devices.
Checked against the vendor's own documentation rather than inferred:

1. **DELETE.** Only `410 Unregistered`, and only subject to the timestamp rule
   below. The documented meaning is "inactive for the specified topic" — not
   that the device is gone.
2. **RETRY.** `429` with a delay, and `5xx` after roughly fifteen minutes with
   backoff. The route is untouched.
3. **NEITHER — and this class had no row.** `400 BadDeviceToken` and
   `400 DeviceTokenNotForTopic` are explicitly not-retryable, and the vendor
   does NOT say they prove the token is dead. `BadDeviceToken` is what a
   perfectly healthy token returns **when it is sent to the wrong environment**,
   and it is also what a malformed or stale token returns — the response cannot
   distinguish them.

**Classifying class 3 as DELETE produces a self-sustaining outage that reads as
churn:** on an environment mismatch every route is deleted, each device
re-registers with the identical token, the next submission fails identically,
and the routes are deleted again. Nothing errors, the loop looks like devices
flapping, and the actual cause is one configuration value. This is the
environment hazard from §8.1 arriving through a different door.

So class 3 is refused, recorded, and **left alone**. Deletion requires positive
evidence of death; "not retryable" is not that evidence.

#### The 410 timestamp rule, which is a race this design would otherwise lose

A `410` carries a timestamp: when the platform confirmed the token was no longer
valid. **The route MUST NOT be deleted if it was re-registered after that
moment.** The device may have obtained a fresh token and registered it while the
submission was in flight; deleting on a stale `410` throws away a route that is
currently correct, and the device will not re-register again until it next runs.

**This imposes a schema requirement**: the route table MUST carry the wall-clock
time of its last registration, and the comparison happens in the same
transaction as the delete. Equality, an unparsable timestamp, and a missing
timestamp MUST be treated as "do not delete".

**The timestamp is NOT sufficient on its own, and a timestamp-only rule loses the
race it was written to win.** Two clocks are involved — the platform's and ours —
and nothing bounds their relationship, so "detect clock skew and decline" is not
implementable as an instruction. Worse, a delayed death notice for an OLD token
can carry a timestamp later than the registration that REPLACED it, and a
timestamp-only predicate then deletes the replacement.

**So the delete predicate MUST compare route IDENTITY, not only time.** The
submission carries the exact route it used; the delete applies only if the stored
row is still that same route — same environment AND same platform token — with
the timestamp comparison as a second condition rather than the only one. Identity
is a local, single-clock fact; time is a cross-clock guess. **Where a local
comparison and a cross-clock comparison can answer the same question, the local
one is the predicate and the clock is at most a tiebreak.**

With identity in the predicate, the conservative direction genuinely costs one
undeliverable notification, and the other direction still costs a silent
unsubscribe.

**A do-not-delete outcome MUST still return a named refusal** rather than
success. The submission did not deliver, and reporting it as delivered is the
silent-success shape this document exists to prevent.

**Known residual, stated rather than closed:** a route whose token is genuinely
dead can persist when the device re-registers the SAME token (an idempotent
re-registration does not advance the timestamp, by §3.1's rule) or when
re-enrollment clears the disabled flag without a registration. Nothing then
reclaims it until a route-changing registration arrives. That is a leak of one
stale row per departed device, not a delivery defect — submissions against it
refuse — and closing it needs a reclamation path that does not exist yet.

**Route identity therefore includes the environment**, because a token is only
meaningful against the environment that issued it. A route keyed on the token
alone cannot represent the case that produces `BadDeviceToken`.

**Registration MUST refuse an environment no gateway recognises** (`400
bad_environment`), rather than storing whatever string it is given. An
unrecognised value — `prod` for `production`, or a capitalised spelling — would
otherwise register successfully and then fail EVERY submission at the gateway
lookup with `internal`, which is retryable: the client retries forever against a
route that can never work, spending rate-limit tokens on each attempt, having
been told at registration that everything was fine. Registration is the only
point where the caller can still act on it.

This is the third instance of one shape on this surface, and it is worth naming
because it will recur: **a refusal whose documented repair cannot possibly
succeed.** The other two were a retryable rate limit charged for a delivery that
never happened, and a storage fault reported as a rate limit. Whenever a refusal
is marked retryable, ask what the client does next and whether that can ever
work.

**There is deliberately no `route_dead`.** An earlier revision had one, and it
contradicted §3.2: death is immediate and unilateral, so a dead route is DELETED
rather than retained in a dead state. A surviving-but-dead route is a state this
model does not have, and naming a refusal for it would have invited an
implementer to create it.

**`key_mismatch` at submit reads PERSISTED state, not a comparison.** Submit has
no device to compare against — that is §3.1a's whole argument for putting the
comparison at registration. So the flag must be written durably when registration
detects the mismatch, and submit merely reads it. A submit-time refusal with no
persisted state behind it is unreachable, which is worse than absent: it reads as
coverage.

**The two platform outcomes must not collapse into one.** A token the platform
calls invalid is permanent and deletes the route; an unreachable platform is
transient and MUST NOT. Treating them alike in either direction is a real defect:
deleting on a transient failure silently unsubscribes a healthy device, and
retrying a permanent rejection burns quota forever against a token that will
never work.

**A submission that returns success when no route exists is the defect this
section exists to prevent**, and it is the worst shape available here: the
caller believes a notification is in flight, the device receives nothing, and
nothing anywhere records a failure. It also MASKS BROKEN REVOCATION — if route
deletion ever stopped working, a success-shaped no-route submit is exactly what
would hide it.

**The boundary is what this surface can KNOW.** Delivery is best-effort past this
point: the platform may drop a silent wake, the device may fail to decrypt, the
user may never look. Those are non-promises and belong in §4.5 — they must NOT be
laundered into an API success that means "accepted" when the caller will read it
as "delivered". **A surface that cannot distinguish its own refusals from the
platform's drops has no observable behaviour at all.**

### 4.2 Ordering

Submissions carry a monotonic per-question sequence, so a retraction cannot be
overtaken by the notification it retracts.

**The sequence MUST be read from durable state, not from a counter in memory.** A
counter re-derived at start reintroduces the inversion under a different name and
passes every test in which nothing restarts.

### 4.3 Collapse key

A submission carries a collapse key so a retraction can clear a notification
already delivered to the device.

**The key is per-*asking*, not per-*question*.** Deriving it from the question's
identity is the obvious implementation and is wrong in both directions:

- reused across askings, a stale retraction kills the notification for a
  *re-asked* live question;
- absent, a retraction cannot clear what is already on the screen. Withdrawal is
  a common outcome rather than an edge case, so this is the ordinary path.

Both failures are silent, and the second is nastier: every component behaves
correctly, the retraction that does the killing is itself correct, and the result
is a notification that never appears.

### 4.3a Implemented submit request and APNs payload

`POST /v1/push/submit` requires a device bearer token and exactly these JSON
keys; unknown or missing keys are bad requests (HTTP 400). There is no legacy
`title`/`body` compatibility path and producers never send notification text.

| Key | Contract |
| --- | --- |
| `x25519_pubkey_hex` | Target device: 64 lowercase hex characters, in the authenticated account. |
| `environment` | Selects the target's enrolled route, unchanged. |
| `sealed_payload_base64` | Sealed blob, validated against its version-derived cap. |
| `kind` | `delivery`, `thread_update`, `room_mention`, `notice`, `notice_summary`, `retraction`, or `resolved`. |
| `collapse_id` | 1..64 bytes of printable ASCII (space through tilde), sent as `apns-collapse-id`; producers use the ask id allocated for this specific request for a decision. Asking the same question again allocates a new ask id, so stale retractions cannot replace the new notification (see §4.3). |
| `interruption_level` | `active` or `time-sensitive`; required even for silent kinds, which only accept `active`. |

The hosted worker builds all notification text. For alert kinds, the title is
the fixed string `Alfonso`. The body is fixed:

| Kind | Body |
| --- | --- |
| `delivery` | `A decision needs you` |
| `thread_update` | `An ask has an update` |
| `room_mention` | `You were mentioned in a room` |
| `notice` | `You have a new notice` |
| `notice_summary` | `You have new notices` |

`notice` carries one user notice and `notice_summary` the hourly attention
summary. Their real title and text travel only inside the sealed payload, for the
phone to show after opening it; the fixed body above is what the phone's push service displays when
the phone cannot open the payload. Both accept either interruption level.

Alert JSON is `{"aps":{"alert":{"title":"Alfonso","body":"<fixed body>"},...}}`.
It uses `apns-push-type: alert` and priority 10. Retractions and resolutions use
`{"aps":{"content-available":1},"cks":"<sealed blob>"}`, with no alert or
mutable-content, `apns-push-type: background`, and priority 5 as APNs requires.
Both classes carry the collapse header. The worker measures the exact serialized
JSON against APNs's 4096-byte cap before sending it.

Alert budgets are `push-src:<sender>` and `push-dst:<target>`, each 120/hour.
Silent budgets are separate `push-src-silent:<sender>` and
`push-dst-silent:<target>` buckets, each 120/hour, so neither class can starve the
other. For the selected alert or silent class, its source and destination
buckets are debited together or neither is.
Typed refusals retain the HTTP-200 `{ok:false,error,retryable,...}` envelope;
success is `{ok:true}`, and APNs 410 remains `no_route`.

### 4.4 Alerting is required through kind

Every submission explicitly selects an alert or silent kind; there is no default.
Retractions and resolutions are silent, and requesting `time-sensitive` for
either is a bad request. The retract wake must be attempted on every retraction,
not only when the sender guesses the app is backgrounded.

### 4.5 What this surface promises

**A delivery attempt, not a withdrawal.** Silent wakes are best-effort on iOS and
may be dropped under low power, so a retraction cannot be guaranteed by push at
all.

The device's reconciliation on open is the guarantee; push is the fast path. This
is stated because reading the retract endpoint as authoritative produces exactly
the UI this feature exists to prevent — a notification for a question that is
already dead.

## 5. Gating

**Route existence is the grant.** Registering a route requires the calling
device's grant; revoking the grant deletes the route in the transaction that
already runs (§3.2).

A second permission check at submit time is deliberately *not* specified.
Permission-to-call and permission-to-receive look identical today and diverge at
exactly the moment that matters — a grant revoked while a route survives. One
fact that cannot disagree with itself beats two facts that must be kept in sync.

**That argument holds ONLY under conditions this section must state, because it
is a claim about a transaction rather than about a policy.** If any of these
fail, the design has not eliminated the synchronisation bug — it has renamed it:

1. **Route deletion and grant revocation are ONE durable commit.** Not a delete
   plus a best-effort call, not a delete plus a sweep, not a background reaper.
   A reaper reintroduces exactly the window this rule claims to close, and it
   does so invisibly because the reaper's own logs look healthy.
2. **Nothing else writes the route table.** A second writer can recreate a route
   after revocation, at which point route existence is no longer evidence of
   anything.
3. **Registration stays grant-gated.** Route existence is only equivalent to a
   grant if a route cannot be created without one.
4. **Grant validation and route creation SERIALIZE with revocation.** This is
   the condition the other three do not imply, and without it the argument
   fails on its own terms: a registration that validated a live grant, then lost
   the race to a revocation, will CREATE A ROUTE AFTER the revocation committed.
   Route existence then means "a grant was live a moment ago", which is not what
   this section claims it means.

   The device need not be malicious or even aware — it is simply a device that
   had not yet learned it was revoked, which is the normal case, since §1 states
   that a revoked device learning of its revocation is a courtesy rather than a
   control. **So the racing registration is the EXPECTED behaviour of a
   well-behaved client, not an edge case.**

   Conditions 1-3 are necessary and are not sufficient. This one closes the
   window; the first three only ensure there is a single window to close.

**What this rule does NOT cover, stated because the wording invites the wrong
reading:** it removes the RECEIVE-side check only. It does not authorise an
unauthenticated or wrongly-scoped SENDER. A caller must still be authorised for
the account and device it is submitting for (`not_permitted`, §4.1a) — "route
existence is the grant" is about the recipient's permission to receive, never
about the sender's permission to send. Reading it as both would let any
authenticated daemon notify any device with a route.

### 5.1 Who may call submit, and why it is not "any authenticated device"

The sender presents **its own device token**, the same credential every other
authenticated route on this worker takes. There is no separate submit
credential: a second credential is a second thing to rotate, revoke, and get
wrong, and the device token already carries the account binding this check
needs.

**The rule: a caller may submit only to devices in ITS OWN ACCOUNT.** The
account is read from the verified token, never from the request body. Anything
else is `not_permitted`.

**Account scope is the whole boundary, and that is a deliberate choice rather
than an omission.** Within one account, any device may notify any other. Adding
a second receive-side grant would reintroduce exactly the synchronisation bug §5
refuses, so the conclusion stands.

**The argument that reached it does not, and the correction matters more than
the conclusion.** I justified it by saying a device that can execute a tool on
your laptop is not meaningfully restrained by being unable to make it buzz.
That dominates along the DEVICE-TO-DEVICE axis and says nothing about the
DEVICE-TO-HUMAN one, which tool execution does not reach at all: a notification
reaches a person, not a machine.

**A device can still put an alert in front of the phone's owner:** any device in
an account can make a sibling's phone show an alert in the operating system's own
voice, at a moment the reader has no context. The worker no longer names the
sending device in that alert; the owner chose the fixed title `Alfonso` and no
subtitle. A compromised device in the same account can therefore send a
notification the phone owner cannot distinguish from one sent by their own computer.
The alert text is limited to the fixed body for its kind, but the sealed payload
content is not.

**Attribution is now operator-only.** Each platform submission has a persisted
audit record naming the verified submitting device and target. Per-submitter and
per-target hourly rate limits constrain the number of submissions. This answers
"which device did this" after the fact for an operator; neither the audit record
nor the limits identify the sender to the person holding the phone.

The alert previously carried the enrolled device name because that title
survives when the recipient cannot decrypt the sealed payload.

**These three verified properties still hold, though none of them makes the
sender visible in the alert:**

1. **The enrolled name is bound into the enrollment proof.** `EnrollPopContext`
   carries `device_name` among its fields and the proof covers their canonical
   serialization, so a device cannot enroll under a name it did not sign for.
2. **A compromised device cannot change its enrolled name.** Renaming requires
   re-enrollment, and both enrollment routes demand an ACCOUNT credential — a
   device token reaches neither. The name is self-chosen at enrollment, so its
   integrity is bounded by account-level credential access.
3. **No caller-authored alert text reaches Apple.** The title is fixed and the
   body comes from the worker's fixed kind table; a device-token holder cannot
   forge alert text in request fields. The sealed payload remains caller-produced
   content and is not constrained by those fixed strings.

**What the boundary must stop is the cross-account case**, and it is not
hypothetical: an account id is a caller-supplied string on this surface, the
Durable Object materialises storage for ANY id it is handed, and a device key
can exist in two accounts at once with neither able to see the other. So a
submit that trusted a body-supplied account would let any enrolled device on the
platform notify any other — phishing delivered through a channel the recipient
has every reason to trust, since notifications from this surface are
indistinguishable at the device from ones their own machines sent.

**Therefore the check is: verified token → account → route lookup scoped to that
account.** The route lookup being account-scoped is what makes it structural: a
caller cannot name a device outside its account, because the lookup cannot see
one. **Do NOT implement this as a comparison between a token account and a body
account** — that is a check someone can later "simplify" by trusting the body,
whereas a scoped lookup has no body field to trust in the first place.

#### The condition that makes a token-borne account id trustworthy

Everything above reduces to one unstated assumption, and stating it is not
pedantry: **the account id inside a verified device token was not chosen by its
holder.** If enrollment let a caller name its own account, the scoped lookup
would work perfectly and hand that caller another account's devices — the
boundary would be structurally sound and completely bypassed.

So this is a numbered condition, exactly as §5 numbers its four:

1. **Enrollment fixes `account_id` from a signed account credential**, never
   from the enrolling client's request. Verified in this worker: the account JWT
   is signature-checked against the account service's JWKS with the issuer and
   audience pinned, and `account_id` is read from that signed payload.
2. **Enrolling into an existing account requires that account's authorisation**,
   which is the same credential — a caller cannot mint one for an account it
   does not control.

**Condition 1's enforcement lives in another repository.** The account service
issues those credentials; this surface only verifies them. That makes it a
cross-repo invariant rather than a local one, and the kind that breaks silently
when the other side changes — so it is written here as a dependency rather than
assumed as a property.

## 6. Content rules the sender and receiver must keep

Both are unenforceable here (§2). They are recorded because the surface is where
someone will look for them.

### 6.1 Question-identifier-only

**The payload may carry only values that are useless without a lookup the device
performs itself.**

Stated as a rule rather than a field list, because a rule answers "may I add this
field?" and a list answers with silence.

The reasoning inverts the usual intuition. Nothing stops an attacker crafting a
notification; the defence is that tapping it loads the *real* question by
identifier from the user's own machine, so a fabricated identifier dead-ends. But
a *real* agent-session identifier resolves to a legitimate agent, and the
fabricated question then renders under its name with every component behaving
correctly. **A forged payload becomes more convincing the more true information
it carries.**

Excluded: session identifiers, agent names, project names, workspace paths.

### 6.2 Version discriminant

The payload carries its own format version, because this surface cannot carry one
for it. If the format changes, submissions keep succeeding here and the failure
surfaces on the device at decrypt time.

## 7. Threat model for this surface

| threat | mitigation | enforced by |
| --- | --- | --- |
| forged notification | question-identifier-only payload; tap resolves against the user's own machine | daemon + device (§6.1) |
| payload read in transit or at rest in the cloud | sealed to the device; opaque here | payload spec |
| revoked device keeps receiving | route dies in the tombstone transaction | this surface (§3.2) |
| retraction overtaken by its own notification | durable monotonic sequence | this surface (§4.2) |
| stale notification survives its question | per-asking collapse key + device reconcile on open | both (§4.3, §4.5) |
| oversized payload silently truncated | reject, naming limit and observed size | this surface (§4.1) |
| forged banner content rendered by the OS | the seal is CONFIDENTIAL BUT NOT AUTHENTICATED at v1 — see §7.1 | device, by refusing to render (§7.1) |

### 7.0 Two implementation traps, recorded before anyone hits them again

**A RECIPIENT CONTEXT IS STATEFUL. Construct a fresh one per open attempt.**
RFC 9180 defines an HPKE context as managing a nonce sequence so a nonce is
never reused across plaintexts; each open ADVANCES that sequence. The same
section states a sender context must not be used for decryption, or the reverse.

So a second open against a context that has already been used fails **even with
the correct key**, and the failure is indistinguishable from a wrong key.

This matters wherever a reader tries more than one key — during a recipient-key
rotation window, for instance. **The natural optimisation is the one that breaks
it**: build the context once, loop over candidate keys. Nobody reviewing that
diff would flag it, and the symptom arrives months later as "rotation is
broken", with diagnosis pointed at the key rather than at the context.

Cited rather than described as experience on purpose: "I was bitten by this"
loses an argument to a reviewer proposing the obvious optimisation, and "the
specification defines the context as stateful" does not.

**AN ENVELOPE NAMES WHAT IT WAS SEALED BY, NEVER WHAT IT WAS SEALED TO.**
The v2 key id is derived from the SENDER's public key. A reader rotating its own
RECIPIENT key therefore gets no hint of which of its keys sealed a given
payload, and must try both for the duration of the window. A sender rotating its
key has no such ambiguity, because the id names it.

Every asymmetry between the two directions falls out of that one fact plus a
second: only a party that must hold a key BEFORE a payload arrives can hold a
stale one. A sender that reads the recipient's key at send time is current by
construction and needs no invalidation path at all.

"Rotation must be symmetric" is the intuitive rule and it is wrong in both
particulars — it was reached for, and corrected, three times during this
design.

### 7.1 The seal authenticates nothing at v1, and what that costs

**Anyone holding a device's PUBLIC sealing key and a route to the phone's push service can mint a
blob that opens cleanly on that device.** The seal is ephemeral-sender HPKE
(`OpModeS::Base`), which gives confidentiality and integrity of the ciphertext
but says NOTHING about who wrote it.

That is why the notification body is generic. Rendering decrypted bytes into an
OS-trusted banner would hand the lock screen to any such author — "Your computer
needs your password" in a notification the operating system presents as
trustworthy. **The generic banner is not a placeholder; it is the mitigation.**
The invariant is therefore NEVER RENDER UNAUTHENTICATED CONTENT, with the
generic banner as the unauthenticated rendering.

**The agreed upgrade** is HPKE `mode_auth`, with each device's existing
`hpke_notification_key` serving as its HPKE identity in BOTH roles — recipient
when receiving, sender static when authoring. RFC 9180 §9.2.3 sanctions one KEM
key pair across modes in parallel, domain-separated by `suite_id`, and notes in
the same paragraph that parallel-mode use has no formal proof at the time of
writing. It is spec-sanctioned, not proven, and that distinction is recorded
here on purpose.

**Reusing the Noise IK static as the HPKE anchor was considered and REFUSED**,
twice proposed and twice withdrawn. The reason is a mechanism rather than
hygiene: an HPKE recipient can be used as a DDH oracle (eprint 2020/243, which
states the procedure applies in Auth mode as well), so making a key an HPKE
participant deliberately exposes it to an oracle that Noise's own security
argument does not assume. Noise scopes its analysis to keys used only with
Noise protocols sharing a hash function; JOSE-HPKE states the same restriction
normatively. Differing KDF labels are NOT a counter-argument — that was weighed
and rejected. Anyone re-deriving this needs a published joint analysis of Noise
and HPKE sharing a static, not an argument from domain separation.

**Key-compromise impersonation, stated because it is a real property of the
upgrade and not a defect to be found later.** DHKEM auth mode does not survive
compromise of the RECIPIENT's private key: an attacker holding the phone's key
can forge authorship without ever holding the sender's (RFC 9180 §9.1).

For this surface that is ACCEPTABLE, and the reason is worth keeping: the phone
is the sole verifier and the sole relying party, so an attacker who holds its
private key has already defeated the surface the banner protects. It also buys
DENIABILITY, which is the better default for a personal notification — only the
recipient can verify authorship, and nobody can prove it to a third party.

**The consequence, which is the part that will matter later:** this seal CANNOT
serve as evidence of authorship to a third party. If some future surface wants
that — an audit trail, a dispute, an attestation — KCI is exactly why auth mode
is insufficient and a SIGNATURE over the plaintext is the shape that works, at
the cost of a domain-separated purpose tag to keep it out of the enrollment
proof's message space.

## 8. Open items

1. ~~**The APNs auth key does not exist.**~~ **RESOLVED** — the key exists, is of
   the right class, and has been exercised against the live platform gateway.
   Two facts from standing it up are worth keeping, because both were nearly
   got wrong:
   - **The signer holds the key bytes, not a capability handle.** The original
     plan was a vault record with a handle, which fails here: the vault has no
     inbound network surface, so a worker cannot reach it. **Consequently
     revoking the handle does nothing** — killing this key means revoking it at
     the platform AND rotating the worker secret.
   - **The key carries no environment marker.** A sandbox key against a
     production build is accepted at submit and silently dropped, with nothing
     in any log this project owns to distinguish it from a quiet week. The
     environment was confirmed by exercising both gateways and reading which
     one refuses by name — it is operator testimony until someone does that.

     **This hazard has a SECOND exit that §4.1a closes**: an environment
     mismatch also makes healthy tokens return `BadDeviceToken`, so a surface
     that treats that as proof of death deletes every route, watches each device
     re-register the same token, and deletes them again. The first exit is
     silence; the second looks like device churn. Same single wrong value,
     two unrelated-looking symptoms, neither naming the cause.
2. ~~**The derived size cap** (§4.1) needs its version-to-overhead mapping written
   down once the payload format is frozen.~~ **RESOLVED** — the format is frozen
   and the mapping is measured, not derived on paper. See §4.1.
3. **Android** is unspecified. Nothing here is iOS-specific by intent — the
   plaintext cap is derived from observed question sizes rather than from any
   platform's payload limit, precisely so this surface does not become an
   Apple-shaped hole. Confirm rather than assume when a second platform lands.

## Local account lookup: `callosum.account_read`

A local consumer can request `{"method":"callosum.account_read","params":{}}`
to read the account id from this computer's rendezvous device credential. Callosum
reloads the credential on every request and returns exactly `{"account_id":"…"}`;
an expired bearer token still identifies the account. A missing credential or
empty device token returns the typed `not_enrolled` refusal, while an unreadable
or invalid credential returns `credential_invalid`. The query is local-only and
is refused to federation peers even if an expose list names it.

## Local device approvals: `callosum.device_approvals_read`, `callosum.device_approvals_watch`, `callosum.device_approval_answer`

These operations require the daemon-stamped **direct caller** and are **never
federated**, including when a profile exposes callosum management. Desktop and
terminal clients hold no device key or cloud credential and make no cloud calls.

`callosum.device_approvals_read` is a query with `{}`. It fetches the account's
pending enrollment and removal views with this computer's credential, checking
account ownership and reconstructing the fingerprint and code from full device
keys. It replies `{"approvals":[...]}`. Each card has `kind` (`join` for an
enrollment, including replacement, or `removal`), `id`, `device_name`, `platform`,
`fingerprint`, `created_at_ms`, `automatic_hold`, and
either `activate_after_ms` or `execute_after_ms`. Removal cards also carry
`code` (12 ASCII digits). Join cards carry no `code` field: the person
approving a join must prove they compared against the code shown on the
joining device itself, and displaying it here would let them copy it without
comparing, so the retype would prove nothing. This is the same rule as QR
pairing, where this computer never displays the pairing confirmation words. A client must ask for
the code shown on the joining device and must never display a code for a join.
A lost device has no screen to compare against, so a removal retype only
confirms the deliberate choice of that device. Cloud times remain decimal
strings; callosum does not judge expiry with its wall clock. Enrollment cards
also carry `predecessor` (null or the cloud's replaced-device identity). Names
and platforms pass through `display_safe`. Approval of this computer's own token
rotation is refused before prompting or signing; another active device or the
protected wait is required. Cancellation is still available.

Account merges are not answerable through these operations: the existing merge
view and notices carry account identities, not device keys or an action
challenge. Merge receipts remain receipts, not approval or cancellation. Merges
are answered elsewhere; callosum invents no merge code or route.

`callosum.device_approvals_watch` is a local management query with
`delivery: "watch"` and empty object params. Its notices are full
`device_approvals_read` bodies, with no envelope: the first snapshot as soon as
available, then changed snapshots at most once per second. Identical snapshots
send nothing. One shared refresher serves all subscribers, using the read's
credential checks and renew-only-on-401-expired-token behavior. A subscriber
joining an in-flight refresh waits for that refresh, never starting another.
An existing cached snapshot is sent immediately. After the last subscriber
leaves, no further cloud reads start; an already-started read may finish. The
cache survives for 30 seconds for reconnects, then is discarded.

Accepted pending or resolved device-approval, removal and merge control notices
(`docs/rdv-wire.md` §5.7), and card-relevant committed registry changes, invalidate the
shared snapshot. Registry invalidation compares membership, display names and
platforms, enrollment lineage/generation, and account/key bindings. Candidate
addresses, presence timestamps, transport sequences and replayed registry or
notice versions do not refetch. While subscribed, a five-minute
backstop also refreshes it. A cloud failure logs a warning, retains the last
snapshot and leaves the watch open; the next trigger or five-minute backstop
retries. With no successful snapshot yet, the watch waits rather than inventing
an empty list. Cancellation, route teardown, module draining or process shutdown
ends the watch with `StreamEnd`. Production-generated notice sequences for both
local inventory watches are in `test-vectors/local-management-watches-v1/`.

`callosum.device_approval_answer` is a mutation taking
`{"kind":"join"|"removal","id":"<ULID>","decision":"approve"|"cancel","code":"<12 digits>"}`.
`code` is required for a join approve and for both removal decisions, and
optional for a join cancel: the joins worth cancelling are the ones the person
did not start, whose screen they cannot see, and cancel only refuses entry, so
it is a safe default-deny. If a code is given on a join cancel it is still
checked, so a mistyped code does not silently pass. It fetches the current pending views without renewing/signing, finds the card,
recomputes the expected code from the full device keys independently of the
card fields, and compares the typed code before any prompt, signature or
network write. Code input
may include CLI-style hyphens and surrounding whitespace. A missing code where
one is required, a mistyped code, and a code given on a join cancel that does
not match are all `fed_bad_request`; nothing is sent. Approval then calls the daemon's `operator.confirm` with kind `enrollment`
on the original route, with the summary `Let "<name>" (<platform>) join your
account?` for a join and `Remove "<name>" (<platform>) from your account?` for a
removal; name and platform pass through `display_safe`. On a platform where the
daemon reports that it has no operator prompt (`operator_presence_unavailable`
with reason `unsupported_platform`), the direct caller's typed code counts as
the operator act, as for computer pairing. Any other refusal, error, backoff or
cancellation before submission sends nothing.
Cancellation never prompts. After consent, callosum renews possession if needed
and submits the signed cloud action (`authorize` for removal approval). It
reconstructs and checks challenge bytes locally and retries once with a fresh
challenge on cloud expiry/spend, exactly as the CLI did. Success replies
`{"approval":<card>}`; callers refresh the pending list afterward. Once submission
starts, route loss cannot guarantee that the cloud did not apply the action.

Missing configuration is `fed_not_ready`. Network, invalid cloud data and local
credential failures are `fed_target_unavailable`, never a successful empty list.
Cloud refusals use `fed_device_approval_refused` with detail `cloud_code`,
`http_status`, and `retry_after_s`. Operator failures use
`fed_operator_confirmation_refused` or `fed_operator_confirmation_backoff`
(with `retry_after_ms` detail). Invalid kinds, unknown/non-pending ids, malformed
or extra params and bad codes use `fed_bad_request`. Non-direct callers get
`fed_not_authorized` before accessing a credential or the network.

`ck callosum devices list`, `approve [join|removal] <id>` and
`cancel [join|removal] <id>` call these operations through the daemon; the kind
may be omitted when the id is unambiguous. They no longer accept key, credential
or control URL flags. For a join approve the CLI prints the card without a code and
prompts `Type the 12-digit code shown on the joining device: `; for a join
cancel it asks `Cancel the join request from "<name>" (<platform>)? [y/N] `
and sends no code. For a removal
it prints the card including its code and prompts
`Retype the 12-digit code to remove "<name>": `. Initiating another device's removal still uses the
existing fresh human sign-in token file flow, and removing this computer is
unchanged. Published samples are in `test-vectors/device-approval-ops-v1/`.

The regular `devices_read` and `devices_watch` remain local-only snapshots with
no network I/O. `self.pending_approvals` is omitted: approval notices currently
store receipt identities, not a locally queryable pending-card list, so no
reliable pending count exists.

## Local device inventory: `callosum.devices_read`

The `ck` terminal's Devices and Home screens request
`{"method":"callosum.devices_read","params":{}}` on the local management
surface. This query accepts only the daemon-stamped `Principal::Direct` route
principal. All module principals (including `reserved:prefrontal`), unverified
callers, and absent principals receive the typed `fed_not_authorized`
refusal. JSON cannot supply caller authority. Missing, non-object or non-empty
params receive `fed_bad_request`. Federation always receives `fed_not_exposed`,
even if an expose list includes the operation. Startup returns `fed_not_ready`;
an unreadable tombstone store returns `fed_target_unavailable`.

Example reply (timestamps and addresses are illustrative):

```json
{
  "devices": [{
    "name": "phone",
    "fingerprint": "0123456789abcdef0123456789abcdef",
    "device_class": "phone",
    "trust": "verified",
    "tunnel": "established",
    "carrier": "direct",
    "since_unix_ms": 1792500000000,
    "last_seen_unix_ms": 1792500001000,
    "away_since_ms": null,
    "subscriptions_live": 2,
    "release_build": true
  }],
  "self": {
    "fingerprint": "fedcba9876543210fedcba9876543210",
    "account_name": "Studio Mac",
    "listen_addr": "0.0.0.0:7841",
    "lan_addrs": ["192.168.1.2:7841"],
    "rendezvous": "disabled",
    "wan_reachability": null,
    "wan_port_mapping": "unsupported",
    "watch_ops_offered": 3,
    "expose_profiles": [
      {"name":"mobile","operation_count":3,"peers_using":1},
      {"name":"tablet","operation_count":1,"peers_using":0}
    ]
  }
}
```

Every peer in the runtime's roster cache appears, ordered by fingerprint,
including pending and unverified entries; the local identity is excluded.
`device_class` is the roster declaration (`phone|sim|computer|unknown`), not a name
or learned platform. `trust` is `tombstoned` when the durable/transient tombstone
gate or roster tombstone applies, otherwise `verified` for local Verified or org
Member, otherwise `suspended` (including Pending, Revoked, Suspended and Dissolved).
Names use the runtime/profile name, falling back to the fingerprint.

A verified paired computer has `hub_conflict: {"their_hub_fingerprint":"<32 lowercase hex>"}`
when it has not yet agreed with this computer's hub and its latest hello names
a different hub. The fingerprint identifies the hub it chose, which may not be
the announcing computer. The member is omitted when no conflict applies. A
conflict holds the hub choice, not the pairing, calls, watches or sharing.

`hub_conflict` carries an optional `their_hub_name` alongside
`their_hub_fingerprint`. When their hub is a verified computer in this same
reply, it is that computer's `devices[]` name, so the card matches the list
it draws beside it. Otherwise it is the account device list name for that
fingerprint, resolved the same way as the top-level `unpaired_hub.name`
(`hub_registry_name` passed through `display_safe`). The member is omitted
when neither names it; the fingerprint is never used as a name.

When the stored choice names a computer that is not verified and paired here,
`hub` is `null` and the top-level `unpaired_hub: {"fingerprint":"<32 lowercase hex>","name":"Workshop"}`
identifies the computer to pair with next. The name comes from the account's
device list, falling back to the fingerprint. Otherwise `unpaired_hub` is
omitted, including when a paired hub is only missing its TLS pin. See the
[inventory examples](../test-vectors/hub-conflicts-v1/README.md).

Tunnel, carrier, transition time and live subscription count use the same
`HealthState` entries as health.check. Tunnel values are `established`, `dormant`,
`dialing`, `awaiting_dial`, `away`, or `closed:<reason>` (health's `unpaired` and
`fed_suspended` membership labels become closed reasons); `carrier` (`direct|relay`) is
absent without an active session. A roster-only peer without a runtime reports
`closed:not_running`, transition time `0` (no recorded transition), no carrier,
and zero subscriptions. `since_unix_ms` is the live tunnel transition time, not a
pairing date; the roster does not persist a per-peer pairing timestamp, so
`paired_at_unix_ms` is not included. A ceremony counter is not a wall-clock
time, and QR-only audit history is not a durable date for every pairing.
`last_seen_unix_ms` is null until the session driver
authenticates a nonempty inbound record; it updates even when that record's
plaintext ends partway through a Fed frame, excludes idle/outbound/empty/rejected
records, and survives reconnects and tunnel
state changes in memory. It is not persisted across process restarts.

`away_since_ms` is a Unix millisecond timestamp for a disconnected paired
computer, and null while connected or for phones and sims. A sleeping computer
is neutral (`away`) in health; a pending poisoned epoch or closed authority gate
and real transport, catalog, store or rendezvous faults still degrade health.
After reconnect grace, computer re-exports remain registered and answer locally
with `fed_peer_away` and `{machine, away_since_ms}` detail before allocating an
effect. The last verified computer catalog is local persisted state, restored
as away after restart and discarded on revocation or a catalog protocol violation.
`devices_watch` snapshots have the same additive field.

`release_build` is `true` only while the device's current session has proved a
release build: its first frame after `hello` was a `session_assertion` (fed-wire
§3.6.1) that verified against the App Attest key recorded for an iOS `phone` row at
pairing, and the advanced assertion counter was stored durably before the
session was marked. It is `false` for every other device and session: no
recorded key, a class other than `phone`, no assertion or one that was not the
first frame, a failed check or replayed counter, and before the first session.
A new session starts `false`, and the mark ends with the session that earned
it; it is never persisted and never changes `device_class`.

`pairing_release_build: true` is separate pairing-time evidence: this phone's
roster records a verified production App Attest proof from QR or remote
pairing. The field is omitted without that proof. It does not assert anything
about the current session or take the place of `release_build`.

`self.fingerprint` is this computer's own static-key fingerprint (32 lowercase
hex), from the same key the WAN listener serves with. `self.account_name` is
this computer's name in the account's signed device list (the registry row for
its own key), passed through `fed_core::pairing::display_safe`; it is `null`
when this computer holds no signed device list for its selected credential
(not enrolled, or not yet synced) or the list does not name it. Reading it is
a store read, so an unreadable store fails the reply with
`fed_target_unavailable` like the tombstone reads.

`self.listen_addr` is the actual bound socket (null without a listener), and
`self.lan_addrs` comes from the existing candidate-advertisement watch. The
background candidate scan caches this presentation order alongside the
published candidates; the request reads that snapshot without interface or
route I/O and releases its watch borrow before building the reply. In this
reply only, addresses on the OS-reported default-route interface come first
(`route -n get default` on macOS; the netlink default route on Linux), preserving
the existing order within both groups. Linux prefers an IPv4 default, falling
back to IPv6 on IPv6-only hosts; the lowest route metric wins within a family.
If the default route or its interface cannot be read, the existing order is
preserved. Route-only changes refresh the cached order on the next successful
scan without republishing cloud candidates or mDNS. This presentation order
does not change advertised addresses or their order. Rendezvous and WAN
values preserve health's JSON types. `watch_ops_offered` counts management
queries marked `watch` in the current local catalog; it is omitted when no
successful catalog is available, rather than inventing a zero. There is no
existing aggregate relay-connection source, so `relay_connected` is omitted.

`self.expose_profiles` is ordered by profile name and reflects the latest profile
successfully accepted by the live exposure applier, not just the boot-time
profile or an edit that has not yet been applied. `operation_count` is the number
of entries in that profile's `expose` list; `peers_using` counts configured peers
whose `expose_profile` names it.

### Named sharing switches: `callosum.sharing_set` and `peer-sharing/v1`

Pairing or re-pairing a computer turns on the automatic shares `claustrum/vault`,
`ckbus/hub` and `entorhinal/hub-move` in the same store transaction as its
verified roster grant. Pairing already carries the operator's approval, so
these defaults need no separate operator confirmation on the computer. Phone,
simulator, desktop-app and unknown-class pairing do not enable them, nor does a
later class edit. No other sharing switch is enabled by pairing. The operator,
through the `ck` command or the desktop app (the daemon's direct caller), can
also enable a module-owned switch without editing `fed-profile.json`:

```json
{"method":"callosum.sharing_set","params":{"fingerprint":"<peer fingerprint>","module":"claustrum","share":"vault","enabled":true}}
```

The `fingerprint` parameter requires the exact 32-hex fingerprint, not a name or
prefix. This local-only mutate operation replies `{}`. Enabling, including re-approval,
uses the daemon's `operator.confirm` with kind `enrollment`, the prompt a daemon
never skips, with the summary
`Let "<peer name>" (<32-hex fingerprint>) use "<label>" on this computer (<n> operations)?`. The name
and label pass through `display_safe`. On a platform where the daemon reports
that it has no operator prompt (`operator_presence_unavailable` with reason
`unsupported_platform`), the direct caller's own request counts as the operator
act, as for computer pairing; any other unavailability refuses. Refusal changes
nothing and returns
`fed_operator_confirmation_refused`; backoff returns
`fed_operator_confirmation_backoff`, with `retry_after_ms` detail when supplied
by the daemon. Disabling needs no prompt. An unknown peer returns
`fed_not_paired`; an unknown switch or incompatible current roster class returns
`fed_bad_request`. A declaration or pairing that changes during the prompt must
be selected and approved again. Non-Direct callers receive `fed_not_authorized`.
Federation always refuses the operation, even if a profile or switch names it.

`ck callosum share <fingerprint> <module>/<share> on|off` resolves the
device using `devices_read` and calls this operation through the daemon. Use the
full 32-hex fingerprint; prefixes are not accepted. An exact fingerprint takes
precedence over name matches. A name is accepted as a convenience only when it
identifies exactly one paired device. Ambiguous names are refused with each
matching name and fingerprint listed, without changing sharing.
The CLI never opens the store or edits the profile for this command.

Module owners declare switches in their manifest's opaque `role_declarations`
under `peer-sharing/v1` (relayed by `catalog.list` since subc-protocol 0.33):

```json
{"peer-sharing/v1":{"shares":[{"id":"vault","label":"Use this computer's vault","operations":["federation.remote_token"],"peer_classes":["computer"]}]}}
```

`id` is a module-local identifier; ids must be unique within the declaration.
`label` is nonempty operator-facing text. `operations` is a set of management
operation names owned by that same catalog entry, not module-qualified paths,
tools or another module's operations. Unknown operations are ignored.
`peer_classes` is a nonempty set drawn from `computer`, `phone` and `sim`. Unknown fields,
wrong types, invalid ids, duplicate share ids or invalid classes invalidate the
whole declaration, granting nothing. Only a nonce-verified entry for the owning
module is accepted; re-export entries and ambiguous duplicate module entries
cannot define switches.

Until claustrum declares, its nonce-verified management entry supplies a built-in
`claustrum/vault`, label `Use this computer's vault`, for `computer` peers only.
It contains the live intersection of these six operations:
`federation.remote_token`, `federation.report_auth_failure`,
`federation.transfer_deliver`, `federation.secret_use`,
`federation.secret_request_flow_approval`, `federation.secret_revoke_flow_grants`.
The first verified claustrum declaration, even malformed, durably retires this
built-in. Missing declarations and downgrades never restore it, and the built-in
and module declaration are never combined.

Automatic shares carry an explicit automatic approval policy. For `claustrum/vault`,
an enabled switch persists an **all-declared** approval:
every operation in its current live declaration is effective immediately,
including newly added watch operations, without a review hold. Removed operations
stop immediately. The declaration's `peer_classes` gate still applies, as do the
computer-only consumed-service rules below. An explicit off is durable across
restarts and vault updates; re-pairing a computer turns the vault switch on again.
Migration 67 enables the vault once for already-paired verified computers. Its
durable rollout marker and explicit off rows travel with trust exports and are
not cleared on import, so a later off is not undone. Importing a pre-67 backup
applies the same one-time default to its verified computers. The vault separately
enforces its own opt-out (`ck auth federation sharing off`); callosum does not
read that setting.

The fixed automatic set for `ckbus/hub` is `ckbus.hub_leaf_issue`, which issues a
leaf credential for this computer's hub, and the read-only `ckbus.hub_status`.
The fixed automatic set for `entorhinal/hub-move` is just the read-only
`hub.move_status`. These reads let a paired computer check hub move progress.
The switches appear with their modules' `peer-sharing/v1` labels; neither has
a built-in declaration. An undeclared switch is not listed, and an undeclared
operation is neither advertised nor callable through these shares.

An enabled fixed share approves its current fixed set, including a newly added
fixed operation such as `ckbus.hub_status`, without separate review. Other added
operations are held with `needs_review` until the operator confirms re-approval
through `callosum.sharing_set`. Such confirmation adds the live operation set to
the fixed approval. Migration 71 enables `ckbus/hub` once for already-paired
verified computers; migration 77 does the same for `entorhinal/hub-move`.
Trust imports from before each rollout apply its one-time default. Rollout
markers and explicit off rows travel with trust exports. An explicit off
survives upgrades and restarts; re-pairing turns the switch back on.
Automatic shares are available only to a peer whose current roster class is
`computer`, even if a declaration also lists phone or simulator classes.
Callosum relays arguments unchanged: the hub reads the caller fingerprint from
the daemon-stamped `fed-computer:<fp>` harness and resolves its machine id through
`callosum.peer_keys_read`.

Every switch other than `claustrum/vault` persists the canonical approved operation set and its
BLAKE3 digest. Its effective grant is the intersection of that approved set with
the live declaration. Removed operations stop immediately; new operations stay
held until the operator enables the switch again. Grants add to the peer's existing
exposure without changing the org-grant/static fallback rule. Overlapping grants
survive disabling another switch. Catalog construction and final dispatch apply
the current roster class, never-federate list and consumed-service rules: ordinary
claustrum operations reach only computers, and the eight phone-vault operations
never reach a computer. Permission changes advance the capability epoch, not the
trust epoch, so established transport sessions are not fenced.

Every `devices_read.devices[]` row includes `shares`, ordered by module and id:
`[{module, share, label, enabled, needs_review}]`. It lists the live switches
available to that row's current class, including disabled ones.
`enabled` here records the operator's approval, even if its effective grant is
empty; the vault's `paired_devices_read` projection instead reports effective
authority.
`needs_review` is always false for `claustrum/vault`; for other switches it is true
only when enabled and the live set includes operations absent from its approval.
An unavailable/malformed declaration contributes no switches
and no grant. `devices_watch` emits when these fields change.

Rows may also include `platform`, the advisory string from the account's signed
device list, passed through `display_safe`. It is absent without a registry
entry; it is neither attested platform evidence nor an admission input.

For computers granted through the computer-pairing ceremony, optional `pairing`
is `granted_here` once this computer commits its roster grant, and
`confirmed_both` only after it durably records the other computer's authenticated
`pairing_result {outcome:"granted"}` for that same ceremony. Silence never proves
the peer committed. A new pairing starts at `granted_here` again; unpair and
roster retirement clear the evidence. Trust export/import does not carry this
local observation, so restored peers have no `pairing` field. Legacy CLI/QR
pairings and phones also omit it: absence means unknown, not `confirmed_both`.
These fields do not change `shares` or `since_unix_ms` (the tunnel transition
time, not a pairing date).

Approvals are Trust state (`peer_sharing` in `TRUST_TABLES`), and the one-way
built-in retirement is a trust-exported migration marker. Unpair removes approval
rows with the other peer projections; journal replay also removes them, so an
older backup cannot restore a retired peer's sharing authority.
Every new pairing identity clears the peer's old switches in the pairing
transaction, then enables the automatic shares for a computer. An attest-only QR
window records release-build proof
for an already paired phone without granting a new pairing; it keeps the pairing
identity and its switches.

### Watching the inventory: `callosum.devices_watch`

The desktop app and the `ck` terminal can follow device status instead of
polling `callosum.devices_read`. Subscribe (not `call`) with
`RouteTarget::ManagementSurface` for `callosum` and the body
`{"method":"callosum.devices_watch","params":{}}`. The manifest declares a
query with `operation_delivery["callosum.devices_watch"] = "watch"` on the
`module_managed` management surface. Callers and params follow the
`devices_read` rules above: only the daemon-stamped `Principal::Direct` is
served, everyone else receives `fed_not_authorized`; params other than an
empty object receive `fed_bad_request`. Federation always receives
`fed_not_exposed`, even when an expose list names the operation. Refusals are
sent before any notice.

Each notice is a complete inventory snapshot, byte for byte the reply body
`devices_read` would send at that moment. The first notice is sent at once.
After that callosum re-reads the inventory once a second and sends a fresh
snapshot when a device appears or leaves, or when any device's `trust`,
`tunnel`, `carrier`, `release_build`, `name`, `device_class`, `shares`, `platform`,
`pairing` or `hub_conflict`, or the top-level `hub`, `unpaired_hub` or `self`, has
changed since the last notice. When a conflict ends, the next snapshot omits
its `hub_conflict` member. Changes to only
`since_unix_ms`, `last_seen_unix_ms` or `subscriptions_live` send nothing on
their own, but every notice carries their current values. Notices are at
least one second apart, so changes inside that second arrive as one
snapshot, and a snapshot identical to the previous notice is never sent.
No per-field change signal exists in the runtime for this inventory, so the
once-a-second re-read is the change detection; it runs the same lookup as
`devices_read` off the async workers, and only while a watch is open.

The watch ends with `StreamEnd` (`HandlerOutcome::Streamed`) when the
subscriber unsubscribes, when the daemon starts draining callosum (the
`module.draining` notice the daemon sends callosum while it tells
subscribers `route.closing`), and when callosum shuts down; it never ends
with a `Response`. Ending at the drain notice lets the `StreamEnd` arrive
before the route is torn down. If the route or connection is lost first,
the watch stops without a terminal frame, because none can be delivered. A
re-read that fails
ends it with the refusal `devices_read` would send (`fed_target_unavailable`)
and the client may subscribe again. Startup returns `fed_not_ready`, as for
`devices_read`. The first-notice and refusal bytes are pinned in
`test-vectors/computer-pairing-ops-v1/`.

### Retired catalog filter in `health.check`

`filtered_catalog_requests` counts local `tool.catalog` requests whose `params`
contain a `capabilities` member, regardless of its value. The member is ignored
and the full catalog is served. `last_filtered_catalog_request_unix_ms` is the
Unix millisecond time of the latest such request, or null if none was received.
Both metrics reset when callosum restarts. They are visible in
`ck health callosum --verbose`.

### Profile health in `health.check`

The `ck` terminal also reads the `profile` object of callosum's `health.check`
metrics payload. It says whether the running daemon serves what the profile
file on disk says, and is `null` when the daemon runs without a profile file:

```json
{"status":"deferred","restart_required":false,"error":"exposure apply deferred: phone"}
```

`status` is one of:

- `current`: the file matches the running profile.
- `drifted`: a setting that sessions capture at startup changed (anything other
  than exposure or adding and removing peers). `last_changed_unix_ms` is the
  file's modification time when it is known.
- `unreadable`: the file could not be read or parsed. The running profile is
  unchanged.
- `deferred`: the file parsed and changes only parts that reload live
  (exposure, peers added or removed), but the live exposure applier has not
  accepted it yet, for example because a peer could not apply it. The daemon
  keeps the last accepted profile and retries at the next check, every 30
  seconds. The exception is a peer whose exposure generation counter is used
  up: the applier closes that peer and stops retrying, and the profile reports
  `deferred` with `restart_required: true` until callosum restarts. These
  cases reported `unreadable` before `deferred` existed.

`error` explains `unreadable` and `deferred`, and is absent otherwise.
`restart_required` is true for `drifted`, and for every status once an apply
has reported that only a restart can recover (the used-up generation counter
above). Every status other than `current` makes health Degraded; the profile
status alone never makes it Failing. Consumers should treat a status they do
not know as degraded.

### Rendezvous credential health in `health.check`

The metrics payload also carries `rendezvous_credential_error`, either `null` or
the fixed string `local_device_credential_invalid`. It identifies a local
device-token/public-pin error detected at startup or by the control client, including a
missing token, an invalid token shape or a token bound to another identity.
It never contains token bytes, file paths or raw decoder errors:

```json
{"rendezvous":"refused","rendezvous_credential_error":"local_device_credential_invalid"}
```

The existing `rendezvous` status values and their severity rules are unchanged.
The diagnostic can appear while the status is still `unreachable`, before a
repeated local failure reaches `refused`. Missing/legacy credentials and readable
JSON with a missing or non-string token allow the daemon to run for repair through
`ck callosum login`; readable public pins and revocations are imported first.

The diagnostic clears when the next local authentication snapshot and identity
checks succeed, or when rendezvous is connected, disabled or waiting for device
approval. `null` does not prove the cloud connection is up. Detailed errors stay
in local diagnostics; desktop and terminal readers should display this reason
without using it as an authorization decision. Older builds omit the field.

### Identity health in `health.check`

The nullable `identity_error` metric carries only two fixed safe strings:

- `identity_unavailable`: startup is waiting for the vault. Registration and
  health are available, but callosum serves no federation or local management
  operations until its identity loads. Health is Degraded during this wait.
- `vault_upgrade_required`: claustrum answered module-secret calls with
  `unknown_method`, meaning that vault version doesn't support module secrets. Callosum keeps every legacy secret file, imports
  nothing, and serves with the temporary file backend. A local WARN names the
  requirement: claustrum with module-secret support (client 0.13.0). Upgrade
  claustrum and restart callosum. This diagnostic alone does not change the
  existing peer/rendezvous severity rules.

The metric is `null` after vault-backed identity startup succeeds. It never
contains a path, key, token, vault error text or version taken from a response.
Consumers must not use it for authorization; older builds omit it. Missing items
are not evidence that the vault is old: a successful module-secret list is
required before any put, and a recorded public identity with neither a vault
identity nor an import file refuses startup rather than silently replacing it.

## Local QR pairing: `callosum.pairing_qr_open`, `pairing_qr_watch`, `pairing_qr_confirm`

These operations let the `ck` terminal pair a phone without spawning the
interactive CLI. All three require the daemon-stamped `Principal::Direct`;
module, unverified and absent principals receive `fed_not_authorized`. A JSON
`principal` is not authority. All three are never federated (`fed_not_exposed`),
even when explicitly exposed. Params are objects with exactly the fields below;
missing fields, wrong types and unknown fields receive `fed_bad_request`.

### Open (mutate)

Request and reply bodies on callosum's local management surface:

```json
{"method":"callosum.pairing_qr_open","params":{"class":"phone","expose_profile":"mobile"}}
```

```json
{"window_id":42,"qr_payload":"<exact QR text>","expires_at_ms":1792500300000}
```

`class` is `phone|sim|app`, and `expose_profile` must name an existing profile group,
exactly as for `ck callosum pair --qr`; an unknown group returns `fed_bad_request`
without replacing the current window. A signed, account-bound device snapshot
and a LAN IPv4 listener are required. The payload is the exact encoded string
the CLI renders, accepted by the existing QR decoder, not an image or a second
envelope. It contains a fresh pairing secret: render it locally, never log it.
`window_id` is a positive JSON integer, and `expires_at_ms` is Unix milliseconds.
Opening expires any existing open, claimed or pending window. Invalid options
do not replace the existing window. The QR expires after five minutes; a
claimed handshake has the existing two-minute confirmation deadline.

No project parameter is accepted. New peer entries store only the existing
session identity; a legacy `bind_identity.project_root` is ignored. Every peer
route and callosum's own vault/key-read routes carry no project.
A peer's session remains profile-authored;
callosum stamps its harness from the verified peer key and live roster class
(fed-wire §8.4). An `app` peer is stamped `fed-app:<fingerprint>`, never
`fed-phone:<fingerprint>` or `fed-computer:<fingerprint>`.

### Watch (subscription)

```json
{"method":"callosum.pairing_qr_watch","params":{"window_id":42}}
```

Use `SubcConsumer::subscribe` with `RouteTarget::ManagementSurface` for
`callosum`, not `call`. The manifest declares a query plus
`operation_delivery["callosum.pairing_qr_watch"] = "watch"`. A subscription is a held request:
the module emits `StreamData` through `RequestCtx::emit`, then returns
`HandlerOutcome::Streamed` to send `StreamEnd`. Consumers read JSON bodies from
`Subscription::events()` and observe `SubscriptionEnd::StreamEnd` at completion.

SDK limitation: the original 0.30.1 probe sent no subscription flag, and `RequestCtx` exposes no
request-kind distinction or way to detect whether a caller consumes events.
The daemon does not refuse a direct unary call to this watch. The handler
therefore emits the current state immediately and ends at the window's terminal
state for every caller; it cannot give a special unary refusal. A plain `call`
does not expose notices; it returns only when the window ends or the plain call
reaches its own shorter deadline. An unclaimed window lasts up to five minutes;
a claimed handshake uses the existing two-minute confirmation deadline measured from its
claim. Clients must use
`subscribe`, not rely on a unary reply or interpret a timeout as pairing refusal.

Notices are current state followed by changes, not a replay log:

```json
{"state":"open"}
{"state":"foreign_attempt","source_addr":"192.168.1.9"}
{"state":"claimed","device_name":"iPhone","source_addr":"192.168.1.8","fingerprint":"0123456789abcdef0123456789abcdef"}
{"state":"granted"}
```

`claimed` is emitted only once the store is **pending confirmation**, not during
the intermediate handshake claim. `fingerprint` is always the full 32-character
lowercase hex key fingerprint, never null. `device_name` is the account registry
name passed through `display_safe`, or JSON `null` when no name is available;
an empty name stays empty. `source_addr` is the source IP without a port for
both `claimed` and `foreign_attempt` (IPv6 has no socket brackets). No fallback
device name or source address is invented. A pending claim missing a peer key
or valid source IP is a store inconsistency: callosum logs an ERROR and emits
`expired` instead of `claimed`, then ends the stream.
Each foreign source is reported at most once per subscription. The only terminal
notices are `granted`, `declined`, and `expired`; exactly one is emitted, then the
subscription ends with StreamEnd. Readers must skip unknown `state` values.
A late subscriber receives the state currently observable in
the store, so rapid transitions between polls can be coalesced. Words, word
hashes and PSKs are never notice fields. Store polling is every 200 ms, only
while a watch request remains open. Unsubscribe, route loss or connection loss
cancels the handler and stops polling without a terminal notice or declining
the window.

`test-vectors/pairing-qr-watch/events.json` pins exact serialized StreamData
bodies generated from the production typed builder, including null and present
device names. Field order is fixed: `state` first, then `source_addr` for
`foreign_attempt`; for `claimed`, `device_name`, `source_addr`, `fingerprint`.
See that directory's README for regeneration and reader rules.

### Confirm (mutate)

```json
{"method":"callosum.pairing_qr_confirm","params":{"window_id":42,"words":"river apple cloud lamp"}}
```

```json
{"result":"granted"}
```

The window must first be pending. Before checking the words, callosum requests
per-call operator approval via `ModuleHandle::confirm_enrollment` (an
`operator.confirm` with kind `"enrollment"`, which the daemon always prompts
for) on the original caller route. The prompt is
`Pair "iPhone" (key 4744 56dd) as a phone with "mobile" access?`; its registry
device name and operator-chosen profile group pass through
`fed_core::pairing::display_safe`, and its short key is the first eight
fingerprint characters. The prompt never includes the words. Set a consumer call
timeout of at least 300 seconds for this operation (the SDK's operator-confirm
deadline is 290 seconds).

Decline, unavailable presence, unsupported confirmation and other confirmation
errors return `fed_operator_confirmation_refused` without consuming the window
or granting trust. Its existing expiry still applies. Cancellation before approval
also refuses without consuming the window. Once approved, cancellation does not
race the commit: callosum reports the actual result. Profile commits are serialized
and retain that lock even if the request future is dropped. On approval, callosum
rechecks pending state and uses the CLI's profile publication and transactional
word/roster checks. Matching words return `{"result":"granted"}` once; a
mismatch returns `{"result":"mismatch"}` and declines the window. The store
also refuses stale/revoked transcripts; these use the same mismatch result as
the CLI's failed comparison and grant nothing. Repeating confirmation on a
terminal window returns `fed_pairing_not_pending`, without prompting again.
Words are never logged or reflected in errors.

SUBC applies a **30-second operator-prompt backoff** after a person declines,
keyed by `(module_id, principal)`. A retry from callosum with the same Direct
principal during that interval is refused without another prompt, even on a new
route or QR window. Unavailable presence and prompt timeouts do not start this
backoff. Callosum still leaves the window pending; its confirmation deadline
continues running. If the person just declined, `ck` should tell them to wait
30 seconds before trying again, not automatically retry in a tight loop.
SDK 0.30.5 preserves the daemon's backoff reason as
`OperatorConfirmError::Backoff`, distinct from a person decline. Callosum maps
it to `fed_operator_confirmation_backoff` and still leaves the window pending.
When the SDK supplies a remaining duration, the error detail contains that exact
unsigned `retry_after_ms` value, including zero:

```json
{"code":"fed_operator_confirmation_backoff","message":"operator confirmation is backed off; QR window remains pending","detail":{"retry_after_ms":29000}}
```

Older daemons may supply the backoff reason without a duration. In that case
`retry_after_ms` is absent, not null or an invented default; the refusal has no
detail. All other operator declines and unavailable confirmation still use
`fed_operator_confirmation_refused`. `ck` can now distinguish a policy backoff
from another refusal and use the supplied remaining duration before retrying.

Other typed refusals: `fed_not_ready` during startup or without a listener,
`fed_target_unavailable` on store/profile/encoding failures or unavailable LAN
hints, `fed_bad_request` for an unknown exposure group, `fed_pairing_not_found`
when watching an unknown window, and `fed_pairing_not_pending` before confirming
any window that is not currently pending.

### Scripted-operator daemon verification

The ignored integration test
`qr_pairing::pairing_qr_management_scripted_operator_and_subscription` needs a
daemon built with `subc-core/test-support`. Supply its binary as
`CALLOSUM_OPERATOR_TEST_DAEMON`; the rig copies it under a `ckdev-` filename,
configures the child's `SUBC_TEST_OPERATOR_SCRIPT`, and tests decline,
unavailable, hang/timeout, approved mismatch and approved matching words. It
waits out the daemon's real 30-second backoff after the scripted person decline
and asserts the provider's prompt/result counts, rather than treating an
unprompted daemon refusal as a consumed script entry. Before waiting, it checks
that an immediate retry returns `fed_operator_confirmation_backoff`, leaves the
window pending and consumes no additional provider prompt. It
also checks terminal-window unary completion, SDK stream termination, no words in notices,
and exactly one grant. No live operator prompt or rendezvous service is used.

Build the test daemon in the sibling subconscious checkout, then run from
callosum (both commands on Linux, not on the operator's computer):

```sh
cargo build --locked --manifest-path ../subconscious/Cargo.toml -p subc-core --features test-support --bin ck-subc-under-test
CALLOSUM_OPERATOR_TEST_DAEMON="$(realpath ../subconscious/target/debug/ck-subc-under-test)" \
  cargo test --locked -p fed-module --test it qr_pairing::pairing_qr_management_scripted_operator_and_subscription -- --ignored --exact --nocapture
```

If `CARGO_TARGET_DIR` is set, use the actual daemon artifact path instead. Run
without `SUBC_MODULE_ID` or a launch nonce: the test process is a direct client.

## Local computer pairing: `callosum.pairing_candidates_read`, `callosum.pairing_candidates_watch`, `callosum.unpair`

These operations require the daemon-stamped `Principal::Direct`; module,
unverified and absent principals receive `fed_not_authorized`. They are never
federated (`fed_not_exposed`), even when explicitly exposed. Request and reply
bytes are pinned in `test-vectors/computer-pairing-ops-v1/`.

`callosum.pairing_candidates_read` (query) takes `{}` and replies
`{"registry":"synced"|"waiting","devices":[{"fingerprint","name","platform","state"}]}`.
The rows are the account registry names the `ck callosum pair` picker lists,
limited to computer platforms (`macos`, `windows`, `linux`), without this
computer's own key, ordered by name. `name` passes through
`fed_core::pairing::display_safe`. `state` is `available` (no roster row, or a
pending one), `paired` (effectively verified on the roster) or `unavailable`
(tombstoned, or revoked, dissolved or suspended on the roster). `registry` is
`waiting`, with no devices, until this computer holds a signed account device
list for its selected credential. Other params receive `fed_bad_request`; a
store failure receives `fed_target_unavailable`.

`callosum.pairing_candidates_watch` is the same query with `delivery: "watch"`
and `{}` params. The first notice is exactly the read's full snapshot; later
notices are fresh full snapshots only when their body changes, at most once per
second. Committed signed-registry, roster and tombstone changes wake the watch;
it does not periodically reread the candidate list. To notice CLI writes from
another process, an open watch additionally compares SQLite `data_version`
every 10 seconds on the blocking pool, rereading only when that revision moves.
This local backstop makes no cloud request and stops when the watch closes.
Store errors use the read's typed refusal. Cancellation, route teardown, module
draining and process shutdown end the watch with `StreamEnd`. Notice sequences
are pinned in `test-vectors/local-management-watches-v1/`.

`callosum.unpair` (mutate) takes `{"fingerprint": <32 lowercase hex>}` and
replies `{}`. It removes that peer's entry from the live profile, written
atomically through the CLI's profile writer so live reload drops it, and then
retires its roster row with the same journal-first retirement as
`ck callosum roster retire`, pinned to the row's current version. The profile
edit comes first because retirement refuses a key the profile still names. A
malformed fingerprint or extra params receive `fed_bad_request`. A well-formed
fingerprint that names a peer in neither the profile nor the roster receives
`fed_not_paired`, so a client can treat it as already unpaired. That code only
ever reaches a local caller: `callosum.unpair` is never federated, so it never
passes through the federation relay's reserved `fed_*` error handling. A
storage failure receives
`fed_target_unavailable`; its message says whether the profile entry was
already removed, and calling unpair again finishes the retirement. Retiring the
row also drops the peer's registry name until the next registry sync, so the
computer can be missing from `pairing_candidates_read` until then.

Deferred-call cleanup follows roster retirement in a separate transaction; it
is not atomic with unpair. The reducer ends queued requests as `target_gone` and
marks only still-unsettled linked send-log attempts ambiguous. Already-settled
outcomes remain authoritative. A startup sweep repeats this cleanup if a crash
lands between roster retirement and reduction. Reversible membership suspension
does not count as unpair.

## Local computer pairing ceremony: `callosum.pairing_computer_open`, `pairing_computer_watch`, `pairing_computer_confirm`, `pairing_cancel`

These run the fed-wire §3.8 ceremony from the local side. All four require the
daemon-stamped `Principal::Direct`; module, unverified and absent principals
receive `fed_not_authorized` before anything is read. All four are never
federated (`fed_not_exposed`), even when explicitly exposed, on the call,
watch and share paths. Request and reply bytes, and a sample of every watch
state, are pinned in `test-vectors/computer-pairing-ops-v1/` (the second
slice of that folder).

`callosum.pairing_computer_open` (mutate) takes `{"fingerprint": <32 lowercase
hex>}` and replies `{"window_id": <integer>, "expires_at_ms": <integer>}`. The
fingerprint must name a computer that `pairing_candidates_read` reports as
`available` and that the profile doesn't already name; otherwise the reply is
`fed_bad_request`. Opening ends any older computer pairing window, and its
sessions get `bye {code:"fed_pairing_expired"}`. The window lives five minutes.
Its role (dialer or acceptor) is frozen from the two keys, and the target's
registry coordinates are pinned for the grant. A computer with no machine id
yet receives `fed_not_ready`. Computer window ids start above 2^32, so an id
names one window across QR and computer pairing.

`callosum.pairing_computer_watch` (query, `delivery: "watch"`) takes
`{"window_id": <integer>}`. It emits the window's current state at once, then
each change, and ends after a terminal state. An unknown id receives
`fed_pairing_not_found`. Each event is one object:

| `state` | Members | Meaning |
| --- | --- | --- |
| `waiting_for_device` | | Nothing to reach yet (dialer), or waiting to be dialed (acceptor) |
| `connecting` | | An attempt is under way; no code yet |
| `code` | `code` (`"NNN NNN"`), `confirm_by_ms` | Compare this code; both operators must answer by `confirm_by_ms`, 120 s after the claim |
| `peer_confirmed` | `code`, `confirm_by_ms` | The other computer's operator said the codes match |
| `paired` (terminal) | `name`, `confirmed_with` (`"prompt"` or `"typed"`) | The local grant committed |
| `declined` (terminal) | `by` (`"here"` or `"peer"`) | An operator said the codes don't match |
| `expired` (terminal) | `by` (`"here"` or `"peer"`) | The deadline passed, or the window was cancelled or replaced, here or on the other computer |
| `failed` (terminal) | `reason` | See below |

`reason` is exactly one of `commit_mismatch`, `protocol` (a frame refused
under §3.8 Strictness, including an equal nonce), `device_changed` (the grant
was refused because the pinned coordinates changed or the device is no longer
a live account device), `confirm_failed` (the operator prompt was refused,
broke or timed out), `peer_failed` (the other computer's
`fed_pairing_failed`, or the connection dropped mid-exchange) and
`interrupted` (the window was owned or consumed when this computer restarted
or shut down, or a local store write failed after the claim; nothing reopens
it).

`callosum.pairing_computer_confirm` (mutate) takes `{"window_id": <integer>,
"match": <boolean>}` and replies `{}`. It is valid only while the window shows
its code (`code` or `peer_confirmed`), once; otherwise `fed_pairing_not_pending`
(or `fed_pairing_not_found` for an unknown id). `match: false` needs no
prompt. `match: true` first asks the daemon's operator confirmation with kind
`enrollment`. An approval counts as `confirmed_with: "prompt"`. The daemon's
answer that this platform has no prompt (`operator_presence_unavailable` with
`reason: "unsupported_platform"`) leaves the direct caller's own answer as the
operator act, `confirmed_with: "typed"`. Every other outcome, including a
decline, a backoff, an unavailable prompt, a timeout or a cancelled request,
fails the attempt (`failed {reason: "confirm_failed"}`) and replies
`fed_operator_confirmation_refused`. The grant writes the peer to the roster as
a verified `computer` with the transcript's machine id, and adds a profile
entry with no `expose_profile`, so a new computer peer is granted nothing.

`callosum.pairing_cancel` (mutate) takes `{"window_id": <integer>}` and replies
`{}` for a QR window or a computer window. An active window ends as expired:
a computer window's sessions get `bye {code:"fed_pairing_expired"}`, and a
pending QR session sends the phone the same. A window that already ended is
left as it is. An id that names neither kind receives `fed_pairing_not_found`.
Cancelling only narrows access, so it needs no prompt.

## Local remote pairing

These operations require a direct caller. They drive the computer roles in
[fed-wire §3.10](fed-wire.md#310-remote-pairing-r614-remote-pair-v1); they cannot
start the new device's side of the ceremony.

- `callosum.remote_pairing_candidates_read {}` replies with `{"devices":[…]}`.
  Each signed account device eligible as a phone or desktop app lists
  `fingerprint`, `short_fingerprint`, `name`, `platform` and `class`. The
  existing computer pairing candidate query is unchanged.
- `callosum.remote_pairing_open {target, device, class}` takes full lowercase
  32-hex fingerprints and a `phone` or `app` class. It requires the current
  verified computer pairing to T on an ordinary session with `remote-pair-v1`.
  It replies `{"attempt_id":"…"}` once the open is queued. The random 32-hex
  attempt id is local; the wire window id and generation are not exposed.
- `callosum.remote_pairing_watch {}` streams `idle` when no attempt exists, then
  states `open`, `connecting`, `code`, `cancelling`, and a terminal `granted`, `declined`,
  `expired` or `failed`. Non-idle states carry `attempt_id`. `code` carries the
  grouped six-digit `code` and `confirm_by_ms`. A refusal can include `reason`
  and, at the hourly limit, `retry_after_s`. A terminal state ends the watch.
- `callosum.remote_pairing_confirm {attempt_id, decision}` takes `confirm` or
  `decline`. Confirm raises the local enrollment prompt; typed confirmation
  uses the explicit `decision: "confirm"` only when the daemon reports that
  the platform does not support the prompt. Cancellation, timeout or
  loss of the prompt declines. An obsolete attempt id gives
  `fed_pairing_expired`. An accepted answer replies `{}`.
- `callosum.remote_pairing_cancel {attempt_id}` cancels the named current
  attempt and replies `{}`. An obsolete attempt id gives `fed_pairing_expired`.
- `callosum.remote_pairing_permission_set {fingerprint, phone, app}` sets T's
  permission for the paired computer. Both switches are booleans. Enabling
  either requires local enrollment confirmation; disabling alone does not.
  On a platform without the prompt, the explicit `true` enabling a previously
  off class is the typed confirmation.
  Success replies `{}`. The permission defaults off and does not survive a
  re-pair. `callosum.pairing_computer_confirm` can also opt in locally with
  the optional `allow_remote_pairing: true`, granting both classes at pairing.
- `callosum.vault_hold_clear {fingerprint, clear}` requires `clear: true` and
  enrollment confirmation on the target computer, then clears the named
  phone's hold and replies `{}`. If the target reports the platform does not
  support the prompt, `clear: true` is the typed confirmation. A remotely
  paired phone starts held; a QR-paired phone does not. While held, the vault
  actions are omitted from its catalog and refuse with `fed_not_exposed`.

T chooses the initial exposure profile from `remote_pairing.profiles.phone`
or `.app` in `fed-profile.json`. Each configured value names an existing
`expose_profiles` entry; a missing assignment disallows that class. The T
device inventory and watch mark held phones with `vault_held: true`; computer
rows with remote pairing activity list `remote_pairing.confirm_classes` and
`remote_pairing.confirmed_devices` (fingerprints).

## Local target discovery: `callosum.push_targets_read`

Before each send, prefrontal requests
`{"method":"callosum.push_targets_read","params":{}}`. This local-only query
accepts only the daemon-stamped `reserved:prefrontal` caller; other callers
receive `fed_not_authorized`, and non-empty or non-object params receive
`fed_bad_request`. It is never federated, even when exposed.

The reply is `{"targets":[...]}`, ordered by fingerprint. Each entry contains
`fingerprint` (32 lowercase hex), the operator profile `name` (or fingerprint
when absent), `device_class: "phone"`, and `target_x25519_pubkey_hex` (64
lowercase hex). Only effectively verified, non-tombstoned roster phones appear;
simulators, computers, unclassified, pending and revoked peers do not.

Each entry's `push` is the validated hosted reply returned by
`callosum.push_device_read` (`GET /v1/push/device/{target}` with the device
credential), embedded unchanged. A failed lookup instead supplies
`"error":{"code":"fed_target_unavailable","message":"could not read push device state"}`
on that entry without failing other targets. Callosum reloads the roster and
reads the worker on every call, with at most four concurrent lookups and the
same validation and timeout as `callosum.push_device_read`. Nothing is cached.

The transport key only names the target: the payload is sealed to
`push.push_seal_pubkey`, **not** `target_x25519_pubkey_hex`. Generated discovery
and refusal vectors live in `test-vectors/push-targets/`.

### Local management caller policy

These policies use the daemon-stamped route principal, never a principal supplied
in request JSON. `Direct` means a local client connected directly to callosum;
the SUBC terminal app uses this for device inventory and QR pairing. Any local
caller includes local modules: the local management client uses this policy for account
lookup. Every
operation in this table is local-only and **never federated**, including when a
peer exposure list names it.

| Operation | Local callers | Federation |
| --- | --- | --- |
| `fed.effect_status` | Any local caller (local effect-status consumers) | Never federated |
| `callosum.identity_read` | Any local caller | Never federated |
| `callosum.account_read` | Any local caller (including the local management client) | Never federated |
| `callosum.account_pin_read` | `reserved:ckbus` only | Never federated |
| `callosum.hub_read` | `reserved:ckbus` only | Never federated |
| `callosum.hub_watch` | `reserved:ckbus` only | Never federated |
| `callosum.hub_set` | Direct caller (desktop app, `ck`), with operator confirmation | Never federated |
| `callosum.leaf_bridge_open` | `reserved:ckbus` only | Never federated |
| `callosum.peer_keys_read` | Any local caller; params ignored; vault-only key kinds, `class` and `pairing_id` only for `reserved:claustrum`; bus seal key only for `reserved:ckbus`, `reserved:claustrum` and `reserved:engram` | Never federated |
| `callosum.peer_keys_watch` | Any local caller; same filtering as `callosum.peer_keys_read`; params ignored | Never federated |
| `callosum.device_approvals_read` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.device_approvals_watch` | Direct caller (SUBC terminal app, desktop app) | Never federated |
| `callosum.device_approval_answer` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.enroll` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.login` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.device_remove` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.device_removal_cancel` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.withdraw` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.devices_read` | Direct caller (SUBC terminal app) | Never federated |
| `callosum.devices_watch` | Direct caller (SUBC terminal app, desktop app) | Never federated |
| `callosum.sharing_set` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.pairing_qr_open` | Direct caller (SUBC terminal app) | Never federated |
| `callosum.pairing_qr_watch` | Direct caller (SUBC terminal app) | Never federated |
| `callosum.pairing_qr_confirm` | Direct caller (SUBC terminal app) | Never federated |
| `callosum.pairing_candidates_read` | Direct caller (SUBC terminal app, desktop app) | Never federated |
| `callosum.pairing_candidates_watch` | Direct caller (SUBC terminal app, desktop app) | Never federated |
| `callosum.unpair` | Direct caller (SUBC terminal app, desktop app) | Never federated |
| `callosum.pairing_computer_open` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.pairing_computer_watch` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.pairing_computer_confirm` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.remote_pairing_open` | Direct caller | Never federated |
| `callosum.remote_pairing_watch` | Direct caller | Never federated |
| `callosum.remote_pairing_confirm` | Direct caller | Never federated |
| `callosum.remote_pairing_cancel` | Direct caller | Never federated |
| `callosum.remote_pairing_candidates_read` | Direct caller | Never federated |
| `callosum.remote_pairing_permission_set` | Direct caller | Never federated |
| `callosum.vault_hold_clear` | Direct caller | Never federated |
| `callosum.pairing_cancel` | Direct caller (SUBC terminal app, desktop app, `ck`) | Never federated |
| `callosum.push_device_read` | `reserved:prefrontal` | Never federated |
| `callosum.push_targets_read` | `reserved:prefrontal` | Never federated |
| `callosum.push_submit` | `reserved:prefrontal` | Never federated |
| `federation_call_when_online` (tool) | Claimed source, except run claims; re-export principal checks and daemon route authorization | Never federated |
| `federation_call_status` (tool) | Request namespace or Direct caller | Never federated |
| `federation_call_cancel` (tool) | Request namespace or Direct caller | Never federated |
| `callosum.paired_devices_read` | reserved:claustrum or reserved:ckbus; returns caller-scoped paired devices, account tombstones and this computer's serving static public key in `self` | Never federated |
| `callosum.paired_devices_watch` | reserved:claustrum or reserved:ckbus; watches the same caller-scoped pairing inventory | Never federated |
| `callosum.remote_providers_read` | `reserved:prefrontal`; local reserved principal only, returns verified computers and registered re-exports | Never federated |
| `callosum.remote_providers_watch` | `reserved:prefrontal`; local reserved principal only, watches the same remote-provider inventory | Never federated |

`callosum.remote_providers_read {}` is a query for prefrontal's remote tool
targets. `callosum.remote_providers_watch {}` has `delivery: "watch"`: it sends
one full snapshot on open, then changed snapshots at most once per second, with
the cadence, coalescing and cancellation behavior of `devices_watch`. Both
require empty object params and refuse other principals with
`fed_not_authorized` before looking up inventory state.

```json
{"version":"1","computers":[{"fingerprint":"11111111111111111111111111111111","box_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Fixture desktop","reachable":false,"modules":["aft","occipital"]}]}
```

The identifiers and name above are synthetic. `computers` contains only
currently verified peers of class `computer`, sorted by fingerprint (the same
32-hex identity used by `paired_devices_read`). Phones, simulators and unknown
classes are excluded. `name` is the pairing name shown by `devices_read`;
`box_id` is the pairing-bound `roster.peer_machine_id`, omitted when unbound.
`modules` is the sorted set of module ids registered here as
`fed:<fingerprint>:<module>`, not this computer's local modules or a desired
catalog that failed registration. Stored catalogs restore these registrations
even when a verified computer has been asleep since our restart. Unpairing,
removal or a class change clears the retained catalog.

`reachable` reports whether a session is up when the snapshot is taken. When
Callosum marks a computer away, the entry includes `away_since_ms`: the same
timestamp as in `fed_peer_away`, as a decimal string in Unix milliseconds.
For a session drop, this is the disconnect time, shown only after the
reconnect grace period expires. If Callosum restores an offline computer from
a saved catalog without a recorded disconnect time, it uses the restore time.
The field is absent after the computer reconnects and whenever the computer
has not been marked away.

Introducing, removing, or changing `away_since_ms` advances `version`. The
watch reflects a computer going away or coming back on its next re-read.
A change only to `reachable`, such as a brief drop inside the grace period,
does not advance `version` or trigger a watch update. Pairing, unpairing,
renames, class or trust changes, and changes to the registered re-export set
also trigger an update when they change the inventory. `version` is a
decimal-string change marker shared by reads and watches within the process,
not a count of writes or a durable clock. Intermediate changes may coalesce.
Samples generated by the production builder are in
`test-vectors/remote-providers-v1/`.

Two operations are the reverse: they are served only to peers and to no local
caller. A local call to either answers `fed_bad_request`, as an unknown method does.

| Operation | Local callers | Federation |
| --- | --- | --- |
| `callosum.consent_key_register` | None | Peers only: a roster phone whose current session's release-build proof (App Attest on iOS) verified, without an exposure entry (fed-wire.md §8.3) |
| `callosum.consent_key_status` | None | Peers only: the same caller rule as `callosum.consent_key_register` |

Both consent-key operations include `computer` (this computer's static public
key, 64 lowercase hex), `device_fingerprint` (the calling phone's fingerprint,
32 lowercase hex) and `pairing_id` (its current `<incarnation>:<ceremony counter>`)
in every success reply. Register replies have `state: "registered"`,
`"already_registered"` or `"replaced"` and a `fingerprint` (SHA-256 of the
SEC1 approval-key bytes, 64 lowercase hex). Status replies have
`state: "registered"` and `fingerprint`, or `state: "none"` without
`fingerprint`; the three identity fields are present in both states. Re-pairing
drops the key, so status returns `none` with a new `pairing_id` and the phone
registers again. Production-handler samples live in
`test-vectors/config-consent-v2/key-operations.json`.

For a config-plan approval the phone signs JCS canonical JSON with exactly
these string members: `v: "ck-config-consent/v2"`, `computer`,
`device_fingerprint`, `pairing_id`, `elicitation_id`, `plan_digest`,
`base_revision`, `decision` and `issued_at_ms`. The three identity values come
from either key operation's reply; the card id and plan fields come from the
card the phone rendered. Callosum checks the id against the card it filed and
the plan fields against its binding; its private `correlation` stays in that
binding, not in the statement. V1 statements are refused at `parse` with reason
code `signature`. Statement and refusal vectors live alongside the key replies.

Each successful hosted push-device reply is streamed with a 64 KiB maximum body,
the same reply cap as `callosum.push_submit`. Oversized replies are refused before
the body is validated; `push_targets_read` reports that lookup as an item error.
`callosum.peer_keys_read` omits the vault-only key kinds
`vault_transfer_x25519` and `fleet_epoch_wrap_x25519` unless the daemon attests
the opener as `reserved:claustrum`. That caller also receives `class`
(`computer`, `phone`, `sim` or `unknown`) and `pairing_id` on every peer entry,
using the same class and opaque `<incarnation>:<ceremony counter>` pairing
identity as `callosum.paired_devices_read`. These values and the key records
come from the same store snapshot, so a re-pair cannot mix their identities.
Other callers receive neither member. The NATS bus seal public key,
`bus_seal_x25519`, is visible only to `reserved:ckbus`, `reserved:claustrum`
and `reserved:engram`. It comes from the vault's `kem:bus-seal:1`. Other key
kinds, including `msgsig_ed25519`, `fleet_record_ed25519` and unknown future
kinds, retain their existing visibility for all local callers. The fleet
epoch-wrap public key comes from the vault's `kem:fleet-epoch-wrap:1`; the
fleet-record verification key comes from `signing:fleet-record:1`. Each uses
its own vault generation as its decimal-string `version` in hello. A key not
yet minted is omitted; omission never clears a key already stored for a peer.
If filtering leaves no kinds, `key_record` is omitted rather than sent empty.
Generated responses and the not-ready refusal live in
`test-vectors/peer-keys-v3/cases.json`; the `peer-keys/` and `peer-keys-v2/`
samples remain published unchanged.

`callosum.peer_keys_watch` uses `delivery: "watch"`. On open it emits the same
complete body as `callosum.peer_keys_read` for the opener. It checks again after
committed key-record and roster changes, with a slow fallback, and emits only
when the filtered bytes differ from the last body sent. Updating a key the
opener cannot read does not emit if the opener's snapshot is unchanged. If
peer runtimes are not ready, the watch returns the same `fed_not_ready` refusal
as the read. Generated watch samples live in
`test-vectors/peer-keys-watch-v1/cases.json`.

## Local hub discovery and choice

`reserved:ckbus` calls `callosum.hub_read {}` or opens `callosum.hub_watch {}`.
The watch emits a complete body on open and whenever the projection changes:

```json
{"hub":null}
{"hub":{"source":"peer","fingerprint":"0123456789abcdef0123456789abcdef","spki_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","generation":"3","candidates":[{"host":"192.168.1.46","port":7422,"kind":"lan"}]}}
```

The hub is null if no choice or a cleared choice is held, the chosen computer is
unpaired here or removed from the account by an account-signed tombstone, or
another computer was chosen and its pin is not known. When this computer is the
hub, `source` is `self` and `candidates` is empty, and the choice shows even
before its pin is known, with `spki_sha256` omitted: ckbus sets up the hub only
after it reads that choice, and the pin exists only after that setup. For a peer, current candidate
addresses are best first and use the announced leaf port. Addresses are advisory;
the hub's TLS public-key pin (the SHA-256 of its SubjectPublicKeyInfo) is the
authority. These ckbus-only operations report the usable hub, not conflicts or
unpaired choices. Direct callers find the same `hub` plus the optional
`hub_conflict` and `unpaired_hub` information in `devices_read` and
`devices_watch`.

Direct callers choose with `callosum.hub_set {"fingerprint":"<32 hex>"}`,
`{"self":true}` or `{"clear":true}` (exactly one selector). A target must be this
computer or a currently paired computer-class peer. Unless a `self` exception below
applies, the operator must confirm
`Make "<computer name>" the hub for all your computers?`, or
`Stop using a hub for your computers?` for clear, using the same prompt and typed
confirmation fallback as sharing: when the daemon reports that this platform
has no prompt, the trusted Direct app's own confirmation counts as the operator
act. There is no confirmation token in the request.

`{"self":true}` skips the first-time prompt if no hub choice has been recorded
(not even a cleared choice) and there are no computer pairing records. Records
still awaiting verification or marked as removed count. Phones, simulators and
desktop apps do not count: hub choices travel only to paired computers. The
setup or upgrade confirmation is enough when the choice affects only this
computer. If this computer is already the hub, including when another request
selects it first, `{"self":true}` returns `{}` without a prompt or write; the
`fingerprint` selector still requires confirmation. If a computer pairing
record or a different hub choice appears before an unconfirmed write, the call
returns `fed_hub_confirmation_required` and changes nothing; retry to confirm
the choice.

Setup and upgrade use `{"self":true,"only_if_lone":true}` to avoid promoting
an existing fleet member. It never prompts. In the same transaction as the
write, it checks that no hub choice or computer pairing record exists. If
this computer is already named as the hub, it returns `{}` without writing.
Otherwise, if any choice or computer record exists, it returns
`fed_hub_confirmation_required` without writing. `only_if_lone` is valid
only as `true` with exactly `self: true`; all other uses return `fed_bad_request`.

A refusal leaves the choice unchanged. An accepted change writes the next
generation with this computer as setter and rotates computer sessions to
propagate it. Hosted hubs cannot be set locally.
The CLI is `ck callosum hub show`, `hub set <name or fingerprint|self>` or
`hub clear`; exact fingerprints take precedence and ambiguous names list matches.
`hub show` prints conflict and pairing instructions alongside the current choice.
To resolve a conflict, confirm `hub set` on each computer that must switch to
the chosen hub. The next session in which both computers name it lets their
later choices propagate normally.

While this computer is hub, callosum queries the local ckbus module's management
operation `ckbus.hub_identity_read {}` at start, on ckbus catalog changes and
every 60 seconds while its pin is missing. It expects `{spki_sha256, leaf_port}`
or `{"hub":null}`. An absent module or operation means no pin yet, not a health
failure. A failed read retains the last known pin, if any; only an explicit
`{"hub":null}` withdraws it. The hub announces its pin in its authenticated hello
(§6 of fed-wire), and only its own session can withdraw the pin held by a peer.

`reserved:ckbus` also calls `callosum.account_pin_read {}` to obtain
`{"account_id":"…","account_signing_key":"…"}`: the account and signing key
pinned by this computer's verified enrollment, never a newly fetched key.
Without enrollment it refuses `fed_not_ready`. All four operations above are
local-only; other callers receive `fed_not_authorized` before params are parsed.

### Leaf bridges: `callosum.leaf_bridge_open`

When ck-bus cannot reach the hub computer's NATS leaf port directly,
`reserved:ckbus` calls `callosum.leaf_bridge_open {"fingerprint":"<32 hex>"}`.
Callosum opens a leaf bridge to that computer (fed-wire §3.9) and answers

```json
{"port":49152}
```

only after the hub computer has connected its leaf port and sent `bridge_ready`.
ck-bus dials its leaf link at `127.0.0.1:<port>`; the hub's TLS runs end to end
inside, so ck-bus's pin of the hub's TLS public key still holds. The listener binds `127.0.0.1` only, accepts
exactly one connection within 10 s and then closes, so no other local program can
reuse the port; with no connection in 10 s the bridge closes. When the bridge
closes for any cause, callosum closes ck-bus's connection at once, and ck-bus
opens a new bridge.

A refused or failed bridge is a typed error and leaves no port listening:

| code | meaning |
| --- | --- |
| `fed_not_authorized` | the caller is not `reserved:ckbus` (checked before params) |
| `fed_bad_request` | params are not exactly `{"fingerprint":"<32 lowercase hex>"}` |
| `fed_not_ready` | peer runtimes are not ready |
| `fed_not_hub` | the fingerprint is not this computer's current `peer` hub (`hub_read`) |
| `fed_bridge_unsupported` | the ordinary session with the hub is down or did not negotiate `leaf-bridge-v1` |
| `fed_bridge_unavailable` | the hub refused, every dial failed, or `bridge_ready` did not arrive |
| `fed_busy` | the hub already carries two bridges for this computer |

Callosum tries the hub's direct candidates first, then a relay pipe: it opens the
pipe itself when its key is the lower one, and otherwise asks the hub computer,
over their ordinary session, to open it (fed-wire §3.9). The
`test-vectors/leaf-bridge-v1/ops.json` vectors pin these bodies.

## Local pairing identity discovery: `callosum.paired_devices_read`

The vault requests `{"method":"callosum.paired_devices_read","params":{}}`
to read this computer's serving identity and paired-device identities. This local-only
**query** accepts the daemon-stamped `reserved:claustrum` and `reserved:ckbus` principals. Other or
missing principals, including `reserved:occipital`, receive `fed_not_authorized`;
missing, non-object or non-empty params
receive `fed_bad_request`. Caller fields in JSON convey no authority. A peer
call is refused with `fed_not_exposed`, even when the operation is exposed.

The vault's reply is `{"self":{"static_public_key_hex":"<64 lowercase hex>"},
"devices":[{"fingerprint":"<32 lowercase hex>","class":"phone",
"pairing_id":"<opaque string>","shares":[{"share":"<id>","enabled":false}]},...],
"tombstones":[{"fingerprint":"<32 lowercase hex>","removal_id":"<string>"},...]}`,
with `devices` and `tombstones` sorted by fingerprint. Both arrays are always
present, including when empty (`[]`).
For ck-bus each device contains only `fingerprint` and `class`, never
`pairing_id` or `shares`. Its `self` and `tombstones` fields are identical to
the vault's. This view does not wait for ck-bus sharing declarations to load.
`self.static_public_key_hex` is the X25519 Noise static public key served by
this computer and pinned by peers at pairing. Its computer fingerprint is the
first 16 bytes of SHA-256 over the decoded 32-byte key, encoded as 32 lowercase
hex characters; a typed `fed-computer:<fingerprint>` can be checked against it.
If the serving identity is unavailable, the operation refuses rather than
omitting `self`. If a snapshot would violate the reply contract, the operation
returns `fed_not_ready` instead of sending it. Class
is `phone`, `sim`, `computer`, or `unknown` for an unclassified roster entry. Class
and fingerprint use the same derivation as the `fed-<class>:<fingerprint>` route
harness. Only effectively verified peers appear: pending, revoked, suspended,
dissolved and tombstoned peers are excluded, including durable and transient
tombstones. Roster eligibility, class and pairing stamp are read from a fresh
store snapshot on every request, without waiting for the roster poller; an
unpair is reflected on the next call. No result is cached.

`tombstones` is the vault's source of account removals for epoch rotation. A
local unpair only removes a device from `devices`; it does not create an account
tombstone. The tombstone list is independent of device class, pairing eligibility
and presence in the roster. It includes one entry for every public key the
store's admission predicate currently considers tombstoned. A key drops out
once a rendezvous-signed re-enrollment (`docs/rdv-wire.md`) raises the key's
supersession watermark above the highest supersession generation among its
tombstones; a key with a tombstone that has no supersession generation never
drops out. Roster eligibility
and account tombstones are read from the same fresh store snapshot.

`removal_id` is built only from immutable tombstone payload fields:
`<issued_at_ms>:<supersession_generation>:<generation>`, where the last field
is the revoke generation. A tombstone without a supersession generation uses
`<issued_at_ms>:permanent:<generation>`. It never depends on stored JSON bytes,
arrival order or a local timestamp, so replay serialization cannot change it.
When a key has multiple tombstones, a permanent tombstone controls if any exists,
choosing the lowest `issued_at_ms`. Otherwise the highest supersession generation
controls, choosing the lowest `issued_at_ms` among ties. The lowest numeric revoke
generation breaks any remaining tie. Admission remains the sole authority for
whether the key appears; selecting a record does not reinterpret supersession.

Each device's `shares` lists only the caller module's live switches available
to the device's current class, ordered by share id, including disabled switches.
For `reserved:claustrum` these are claustrum's switches; another module's switches
never appear. `enabled` is true only when the switch is enabled and has a
non-empty effective grant, using the same live computation as `devices_read`.
The vault reconciles its standard member grants from these switches at startup
and on every snapshot, rather than receiving pushed grant changes.

`pairing_id` is an opaque string, compared by **equality only**, built as
`<fed_identity incarnation>:<ceremony_counter>` using the store's existing
incarnation text and the peer's persisted decimal ceremony stamp. It is not a
roster version or timestamp, and must not be ordered or parsed by consumers.
Every successful CLI, registry or QR pairing, including a re-pair that changes
the device's class, records a fresh ceremony counter in the pairing transaction.
Re-pairing, even after forgetting the peer, changes the id; a daemon restart
preserves it.

Trust import deliberately leaves ceremony counters at their existing non-NULL
default `0`, and the imported sequence may later repeat an exporting store's
counter. Import mints a fresh store incarnation, so neither that imported row
nor a later re-pair can reuse an earlier store's pairing id. Legacy rows without
a recorded ceremony stamp likewise use their store incarnation with counter
`0`. Consumers compare a recorded `pairing_id` with the device's current id by
equality. **Any change**—a re-pair or a trust restore—means a new
pairing identity. Generated request, response and refusal vectors live
in `test-vectors/paired-devices-v3/cases.json`, including the ck-bus view.
The earlier samples in `test-vectors/paired-devices/` and
`test-vectors/paired-devices-v2/` remain unchanged.

### Watching pairing identities: `callosum.paired_devices_watch`

Subscribe to the local management query with
`{"method":"callosum.paired_devices_watch","params":{}}`. Its manifest delivery
is `watch` on the `module_managed` management surface, not `serial`. Caller
authorization, params validation and refusals follow `paired_devices_read` in
the same order: empty-object params are required, then only `reserved:claustrum`
or `reserved:ckbus` is admitted, then startup readiness and the inventory are checked. Federation
always receives `fed_not_exposed`.

The first notice is the complete `paired_devices_read` reply at once. A fresh
full snapshot follows when a device is added or removed, its `pairing_id` or
class changes, its caller-scoped `shares` change, or the current account tombstone
set changes (including a new removal or its supersession). A serving identity change
also produces a snapshot. As with `devices_watch`, the inventory is re-read
off the async workers once a second while the watch is open; notices are at
least one second apart, changes coalesce, and identical snapshots are suppressed.
Changes to another module's switches do not produce a notice.

Unsubscribe, daemon drain and shutdown end the watch with `StreamEnd`, never
`Response`; loss of the route or connection stops it without a terminal frame.
A failed re-read ends with the same refusal as `paired_devices_read` so the vault
can subscribe again. Generated initial snapshots and refusals are included in
the paired-devices vectors.

### Local bus account-removal event: `device_removed.v1`

Callosum publishes `ck.{acct}.event.callosum.device_removed.v1` with
`{"fingerprint":"<32 lowercase hex>","removal_id":"<string>"}` and an optional
`"box_id":"<32 lowercase hex>"` member, in canonical member order
`fingerprint, removal_id, box_id`. The box id is the computer identity bound at
pairing (`roster.peer_machine_id`), copied into the outbox before the roster row
can disappear. It is absent for computers paired before schema 33; readers must
accept events with or without it. `Nats-Msg-Id: <fingerprint>:<removal_id>` stays
the same whether or not `box_id` is present. The id uses the same payload-derived
selection as the inventory's `tombstones`, not a hash of stored JSON.
Samples are in `test-vectors/device-removed-v1/`: the original `cases.json`
omits `box_id`, and `box-id-cases.json` includes it.

Migration 70 adds an ephemeral delivery outbox. An account tombstone and its
outbox row commit in one transaction when the key is already a computer in
the roster (any trust state), is currently banned, and its selected removal id
changes. Non-selected history and replay add no row. A key that joins the
roster after its tombstone adds no event; removal is about computers already
known locally. Local unpairing produces no event. A superseded ban followed
by a new ban emits the new selected identity.

Migration 73 adds the nullable outbox `box_id` column. New rows copy the roster's
pairing-bound id in the tombstone transaction; already queued rows remain null
and publish the original two-member payload.

The background publisher drains at startup and wakes on committed outbox
inserts. A 60 s backstop also picks up inserts from another process. It
obtains its local credential through `cortexkit-bus-client` and ck-bus, never
receiving a seed. It deletes a row only after the bus acknowledges the publish.
An outage leaves the row intact, logs once, and retries with delays of 1 s,
doubling to 60 s. Bus failures never block a store write, a local call or
startup, and do not fail health. Retries reuse the same message id; consumers
must deduplicate because broker deduplication has a bounded window.

## Local producer operation: `callosum.push_submit`

The producer path is **prefrontal → `callosum.push_submit` → hosted
`POST /v1/push/submit` → APNs**. Prefrontal seals the payload using the key returned
by `callosum.push_device_read`; callosum performs no sealing and holds no APNs
key. It reuses the profile rendezvous URL, device credential and 10-second
HTTP client used for the device read.

The local request is `{"method":"callosum.push_submit","params":{...}}`.
Params are exactly `target_x25519_pubkey_hex` (64 lowercase hex), `environment`
(`sandbox` or `production`), `sealed_payload_base64` (nonempty standard base64,
optional padding; decoded, version 2 only,
at least 10 and at most 2,105 bytes — the version byte, an 8-byte sender key
id, then the encapsulated key and ciphertext; see §4.1), `kind` (`delivery`,
`thread_update`, `room_mention`, `notice`, `notice_summary`, `retraction`,
`resolved`), `collapse_id` (1–64 printable ASCII
bytes), and `interruption_level` (`active` or `time-sensitive`). Silent kinds
`retraction` and `resolved` cannot use `time-sensitive`. Invalid params return
`fed_bad_request`, naming the field, before any HTTP request. Sealed-payload
refusals read `params.sealed_payload_base64 has unknown version` for any first
byte other than 2 (including retired version 1), `params.sealed_payload_base64 is too short for version 2`,
or `params.sealed_payload_base64 exceeds N decoded bytes`, where N is the cap of
the frame's version. Callosum checks only the frame's version byte and decoded
length; it never opens the frame, and forwards `sealed_payload_base64` unchanged.
Version 1 is refused with the same code and message as every unknown version,
regardless of its length. The HTTP JSON
contains exactly those six fields, with the target renamed `x25519_pubkey_hex`;
there are no `title` or `body` fields.

This local management operation is a **mutate**, not a query. Callosum retains
the SDK's daemon-stamped `RouteBindRequest.principal` by channel and epoch and
uses `RequestCtx.route_handle()` to find it. Only `reserved:prefrontal` may
submit; all other or missing principals return `fed_not_authorized` naming the
caller before HTTP. Route teardown removes the retained principal. The
operation is never federated, even if included in an expose list.

HTTP 200 response bytes are read through an explicit **64 KiB cap** and returned
unchanged up to and including that limit, preserving key order and spacing.
The cap applies to streamed bodies even without `Content-Length`. An oversized
reply produces `{"ok":false,"error":"rendezvous_indeterminate","retryable":true}`
because the push may already have gone out. Known connection establishment or
request construction failures produce
`{"ok":false,"error":"rendezvous_unavailable","retryable":true}`. Ambiguous
send failures, post-send timeouts/resets and response-read failures produce
`{"ok":false,"error":"rendezvous_indeterminate","retryable":true}`: delivery
may have occurred. HTTP **400 and 401** return
`{"ok":false,"error":"rendezvous_refused","retryable":false,"observed_status":N}`:
the worker refuses these before any platform call. **Every 5xx** returns
`{"ok":false,"error":"rendezvous_indeterminate","retryable":true,"observed_status":N}`:
a Cloudflare 502/504 or a worker exception can follow the APNs call, so the
status does not prove non-delivery. **Every other non-200**, including 429 and
other 4xx, uses the same indeterminate, retryable mapping; the worker defines
no such reply today, so no delivery outcome can be inferred. Non-200 response
bodies are ignored.
Missing rendezvous or credential returns `fed_target_unavailable`, as with
push-device reads. Each validated submission logs kind, outcome code and the
first eight hex characters of the target fingerprint, never payload or token.

Local-operation vectors live in `test-vectors/push-submit/`.
`worker-replies.json` vendors the exact route replies produced in cortexkit-cloud;
the generated `responses.json` holds only callosum-produced outcomes, and
`sealed-versions.json` holds retired version 1 refusals and the version 2 size
boundaries. This contract is to be published as `push-submit-vectors-v3.0`
after review and dependency confirmation; generation does not create the tag.

## Changelog

- **`computer-pairing-ops-v1.1`:** adds `callosum.devices_watch`, a
  direct-caller watch of the device inventory, and `self.fingerprint` and
  `self.account_name` to the `callosum.devices_read` reply (and so to every
  watch notice). `callosum.unpair` for a
  well-formed fingerprint that names no paired device now returns
  `fed_not_paired` instead of `fed_bad_request`; malformed input is still
  `fed_bad_request`.
- **`push-submit-vectors-v3.0`:** `callosum.push_submit` now refuses sealed-push
  envelope v1 as `fed_bad_request` / `params.sealed_payload_base64 has unknown version`
  before network I/O. The current iOS beta client no longer opens v1, so accepting
  it locally would forward a push the receiver cannot use. Accepted requests and
  non-version validation cases now use v2; the 2048-byte plaintext limit and v2
  framing boundaries are unchanged. Authentic cloud `worker-replies.json` bytes
  are unchanged pending regeneration from the live rendezvous route by the
  cortexkit-cloud maintainers.

## Local deferred-call tools

Callosum registers a ToolProvider on its own module id. Requests use the tool
body `{name, arguments}`; these tools are local only and a peer naming one is
refused `fed_not_exposed` regardless of the exposure profile. The module declares
`scope-on-behalf-of/v1`, `flow-scopes/v1`, `flow-identity-scopes/v1`,
`agent-run-scopes/v1` and `route-authorize/v1`, in addition to `bind-no-project/v1`.
The caller principal and source scope come exclusively from the daemon's bind
stamp, never from arguments.

The manifest also declares `tool-provider/v1`. Its tool route serves
`role.describe` and `tool.catalog` as role operations, never as model tools.
`role.describe` indexes `callosum:federation.deferred_call/v1` in
`tool_capabilities` for discovery without advertising catalog filtering. The
full catalog lists all three tools with that tag so callers can filter locally.
The retired `params.capabilities` selector is accepted and ignored so stored
plans that still send it receive the full catalog. Other params and named presets
are refused as `invalid_request`, naming the offending field in `detail`. No
system text or notice templates are served.
Catalog answers include stable generation/content digests, structural schema
digests, semantics version 1 and the manifest execution modes. `digest_only`
returns only generation and catalog digest. Calls also accept the optional
`ToolCallRequest` correlation fields, `call_key` and `schema_pin`; malformed
keys or pins are refused, and a changed pinned schema or semantics receives
the corresponding typed tool-provider refusal. An unknown tool receives
`unknown_tool` with `detail.tool`, before parsing deferred-call arguments.

### `federation_call_when_online`

Arguments are exactly `{machine_fingerprint, surface, module, name, arguments,
expires_in, client_request_id}`. `machine_fingerprint` is 32 lowercase hex digits;
`surface` is `tool` or `management`; `module` is the remote module id, not a
`fed:` id. `arguments` is an object. `expires_in` is an integer number of seconds
from 61 through 86,400 inclusive (0, 60, 86,401 and fractional numbers are
invalid). `client_request_id` is an RFC 4122 variant UUIDv7. Unknown members are
invalid. Callosum uses the direct-call body canonicalizer, producing
`{name, arguments}` for tools or `{method, params}` for management operations,
including fed-wire strict-JSON validation. Binary request payloads are not part
of this contract.

The reply is `{request_id, state}`. Admission fixes the deadline once; retrying
never extends it. A receipt maps the derived namespace and client id to the
request id. Its digest is SHA-256 over the UTF-8 compact JSON array
`[machine_fingerprint, surface, module, name, arguments, expires_in]`, with object
keys recursively sorted. Receipt hits return the original id and current state,
or `pruned` if its row is gone, even after the target's mark or authorization
changes. A changed digest is `request_id_conflict`. Concurrent misses repeat the
receipt and capacity checks in the admitting transaction, inserting one row and
one receipt atomically.

Submit checks run in this order, and the first failure wins:

1. Params (`invalid_params`).
2. Claim derivation: no claim, unauthorized owner, or an authorized stamp that
   cannot be represented is `deferred_claim_required`; a run is `deferred_run_claim`.
3. Receipt lookup (`request_id_conflict`, or the original reply).
4. On a miss, id time: more than five minutes ahead or at/below the retirement
   boundary is `request_id_expired`. The boundary is a durable high-water mark of
   the timestamps of retired client ids. Receipts older than eight days whose
   requests are terminal may be retired; deleting a receipt advances the boundary
   in the same transaction. A trust import restores paired-device trust into a
   fresh store incarnation without copying deferred calls or receipts. The local
   time recorded when that import is applied (its marker time), plus ten minutes,
   is also a lower bound on the retirement boundary.
5. Target (`target_unknown` if neither re-exported nor away). An away computer
   is a still-paired computer whose disconnected re-exports and last verified
   catalog are retained locally. Next check the catalog mark
   (`not_deferrable`), re-export principal policy (`not_authorized`, including
   the vault's `reserved:claustrum` restriction), then daemon `route.authorize`.
   Only `authorized` admits. `not_authorized`, `claim_changed`, `scope_ended` and
   `epoch_changed` map to `not_authorized`; `proof_required` maps to
   `proof_required`; `target_absent`, `indeterminate` and a five-second timeout
   map to `authorization_unavailable`. A control-call error such as
   `route_authorize_not_permitted` is a logged callosum fault, never a target
   authorization judgment, and also admits nothing (`authorization_unavailable`).
6. Receipt caps (`receipts_full`), then row, byte and terminal-slot reservation
   caps (`capacity_full`), then admission. No submit refusal creates a request
   row or receipt. No store transaction remains open during daemon authorization.

Namespaces identify an agent by id, a worker by owner module and scope ref, or
a flow by `flow_id`, `flow_version`, `flow_install_id` and `flow_code_hash`.
Flow submits are admitted but get no notice; flow callers poll status. A run
submit has a source scope stamped with `run_id`, representing an agent run
rather than a persistent agent session (a head), its worker, or a flow identity.
Run submits and unscoped submits are not admitted.
The stored admission context retains the attested principal, scope owner/ref/
epoch, expected stamp fields, derived claim and destination `fed:<fp>:<module>`
for authority checks on later attempts.

### `federation_call_status` and `federation_call_cancel`

Each takes exactly `{request_id}`. Status returns
`{request_id, client_request_id, state, stop_requested}`. State is one of
`queued`, `dispatching`, `sent`, `outcome_pending`, `settled`, `never_ran`,
`expired`, `cancelled`, `target_gone`, `source_gone`, `refused_before_send`, or
`outcome_unknown`. Terminal states add `outcome_kind` and `outcome_code`.
If a result of at most 1 MiB was kept, it is `result` as a strict-JSON value when
not sent binary; otherwise it is `result_base64` as standard base64 bytes.
The stored binary flag decides even when binary bytes happen to look like JSON.
Recovery status replies do not carry a binary declaration, so recovered response
bytes without that proof are treated as binary and returned as base64.
If the result was not kept, `result_size` reports its size instead.

Cancel returns `{request_id, state, stop_requested}`. A queued request ends
`cancelled` atomically. A request in `dispatching`, `sent` or `outcome_pending`
keeps its state and records `stop_requested: true`; it may have reached the peer.
A best-effort wire cancel does not prove non-dispatch. The reducer finishes the
current attempt honestly and no later attempt starts. A terminal request is
returned unchanged.

The caller's daemon-stamped claim must derive the request's namespace, or its
route principal must be `Direct` (the person). A claimed caller from another
namespace gets `{request_id, state: "unknown"}` and changes nothing. A caller
that is neither is refused `not_authorized`. Any id without a row, including
one pruned or lost to a trust import, gets the same `unknown` answer: it never
asserts that an earlier call did not run.

The production-generated tool vectors and receipt digest are published separately
from the fed-wire vectors in `test-vectors/fed-deferred-tools-v2/`.
