# push-wire: notification delivery and callosum local operations

This document specifies two related surfaces. Sections 1 to 8 define the hosted push surface: the routes and the submit endpoint that the CortexKit rendezvous service uses to deliver sealed notifications to phones, beside the control plane in `rdv-wire.md`, whose identity material, authority model and refusal shapes it shares. The unnumbered sections after §8 define the local management operations that callosum (binary `ck-callosum`) serves through the subc daemon, including `callosum.push_submit`, the local path that hands a sealed notification to the hosted surface. Both surfaces are in use; changes arrive as new payload versions (§4.1, §6.2), new kinds, new operations and new versioned test-vector sets, and the revision history at the end records each one. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119, and where the text names a set under `test-vectors/`, that set pins the exact bytes.

The [computer page and its actions](#computer-page-and-actions-for-paired-phones)
are served to paired production phones over federation, not to local callers.

---

## 1. What this surface is for

A device holding an unanswered question should learn about it without polling.
That is the whole feature.

It matters more than it looks because of who consumes it. The phone client is a
deliberately lazy peer. It keeps no standing control connection, and on a home
network it connects to its daemon directly and opens no cloud connection at all.
For a resident daemon this endpoint would only speed up an existing channel. For
the phone it is the only unsolicited channel from the cloud plane: anything the
cloud ever needs to tell a phone travels this one route.

That fact constrains the other direction too. The phone's laziness is safe only
because revocation is enforced on the server side, unconditionally, at every
dial, from the serving daemon's own durable tombstone store. A revoked device
that learns of its revocation is receiving a courtesy, not a control. If
enforcement ever moved to trusting a peer's own view of its status, the phone
client's design would become unsafe without any change to the client.

## 2. Trust boundary

Three parties each hold exactly one thing:

| party | holds | cannot |
| --- | --- | --- |
| composing daemon and its vault | plaintext, recipient public key, and the sender's keys and secrets | — |
| this surface | sealed bytes, route table | open a payload sealed to the phone's acknowledged key |
| device | recipient private keys, acknowledged sender public keys and shared secrets | — |

**How the composing daemon obtains the recipient's public key.** Submit requires
`sealed_payload_base64`, so the sender needs the recipient's public sealing key.
The paired phone sends its current key as `sealKey` in `push.sender_key_ack`
over its direct session (§7.2). The sender records it for the phone fingerprint
from the route, not a fingerprint supplied by the request. When a key is
recorded, the sender seals only to that key and uses the hosted lookup (§3.1b)
only for routes. A different key from the service cannot make the sender use
it. The sender logs the difference once per phone per start, since it can also
follow an ordinary phone key rotation.

For an older app that has not acknowledged a sealing key, the sender still
uses the service's key and logs which phone needs that fallback. That key is
stored at enrollment (`push_seal_pubkey_hex`) and is available only through the
same-account lookup. `GET /v1/device/record`, the peer profile and the federation
catalog do not carry it. Neither the route registration checks (§3.1a) nor the
account boundary of the lookup (§3.1b) changes.

A sender that holds the provider credential itself may bypass this surface and
deliver to the platform directly. None of the above applies then, because no
relay is involved. This surface is needed when a host that does not hold the
provider credential has to send.

**This surface enforces a byte cap and nothing else about payload content.** It
applies no schema, no field list and no interpretation of the sealed bytes. That
is a design choice, not a gap: the payload is sealed to the device, so any check
here would require the cloud to hold a key, which would make the sealing
pointless.

**The one exception**, stated here so §4.1 does not contradict this section: the
leading version byte is read, and only to select which byte cap applies. It is
not parsed or validated against a schema, and nothing else is derived from it.

The exception needs a guard. The sender chooses the version byte and this
surface cannot verify it: the version is authenticated as associated data inside
the seal, so the device detects a false version and this surface cannot. A
sender that declares a version with larger overhead would therefore buy itself
more accepted bytes. **An unknown version byte MUST therefore be refused, naming
the observed value.** Refusing unknown versions limits the lie to versions this
surface has a measured cap for; without that rule the version-derived cap would
be a hole rather than a refinement.

The remaining risk is accepted and small. A sender may still declare a known
version other than its true one, gaining at most the difference between two
known caps. The table of caps bounds that, and closing it entirely would require
parsing the payload, which this section forbids.

Wherever a rule about payload contents appears, its consequence applies: **a
content rule is enforceable only at composition and at consumption, never in the
middle.** Two such rules exist (§6), and the daemon and the device keep them.

## 3. Routes

A route is `(account, device) → {platform, token}`.

### 3.1 Registration

Registration is authenticated with the same device bearer token as every other
control-plane route (`rdv-wire.md` §2). Registration is **idempotent**:
registering an identical `(device, environment, token)` again is a no-op
success, never a duplicate rejection.

Idempotent means the row does not change, including its timestamp. This is not a
free choice, because §4.1a reads `registered_at_ms` to decide whether a death
notice is stale. If an unchanged re-registration advanced the timestamp, a device
that merely relaunched would look newer than every death notice, and its route
could never be reclaimed.

The update path has the converse constraint. A registration that changes the
row MUST advance the timestamp strictly, even when the wall clock has not moved
or has gone backwards. A rotation within the same millisecond that left the
value equal would be indistinguishable from no registration at all. §4.1a treats
that case as do-not-delete, which is safe, but the route could then never be
reclaimed after a genuine death. Take `max(now, stored + 1)`.

**Registration MUST run when enrollment completes, not only when the app
launches.** On a fresh install the launch-time registration runs before the
device credential exists. It succeeds, registers nothing and reports success:
an operation that ran, could not have had an effect, and says so nowhere. The
result is an enrolled, permitted device that receives nothing until its next
launch.

**Issuers.** `environment` names the platform that issued the token, and a route
is one per device and issuer:

| `environment` | Issuer | `platform_token` |
| --- | --- | --- |
| `sandbox`, `production` | Apple, the two APNs environments | 32 to 200 hex characters, even length; stored in lower case |
| `fcm` | Google, Firebase Cloud Messaging | the app's Firebase Installation ID: 1 to 256 characters of `A-Z a-z 0-9 _ -`; opaque, stored exactly as sent |

A phone may have an Apple route for a test build and one for a release build at
the same time. With `fcm` there's one route: a new installation ID replaces the
old one, also when a test build replaces a release build. The service refuses an
issuer that it has no credential for with `bad_environment`, so a phone never
registers a route that can't deliver.

**An Android phone registers its route also whenever it connects to a computer,**
beside every launch and every foreground. It doesn't register while the person
doesn't allow notifications, because an urgent message that shows nothing makes
Google treat the app's later messages as less urgent.

### 3.1a Sealing-key fingerprint at registration

The cloud holds two values for a device, and they refresh in opposite ways:

| value | written | refreshed |
| --- | --- | --- |
| platform push token | route registration | every launch and every foreground, unconditionally |
| sealing public key | enrollment ceremony | **never** |

So a stale token heals itself on the next launch, and **a stale sealing key never
does.** The device can regenerate its keypair without re-enrolling, for example
after a keychain wipe, a reinstall or any other reset of device storage that
leaves the enrollment record in place. The stored key is then wrong permanently.
Enrollment stores the sealing key; `rdv-wire.md` describes that step.

A notification sealed to a key the device no longer holds arrives and never
opens. Nothing reports an error: the submission succeeds, the platform accepts
it, and the device shows its pre-decrypt placeholder. At every layer the failure
looks like several unrelated causes.

**Registration MUST therefore carry a fingerprint of the sealing key the device
currently holds, and a mismatch MUST be refused visibly rather than repaired
silently.**

Three things must exist before that requirement can be implemented. Shipping the
refusal without them turns a silent failure into a permanent one:

1. **A server-side read of the stored sealing key.** The authenticated
   `GET /v1/push/device/:x25519_pubkey_hex` route (§3.1b) returns it only when
   the target is in the caller's account and has a deliverable route. The
   registration handler reads the column directly, but a composing sender needs
   the read before it can seal anything.
2. **A distinct refusal the client can act on** (`key_mismatch`, §4.1a), naming
   re-enrollment as the repair. Without it the device sees a generic failure and
   retries forever, and a refusal that cannot be acted on looks like an outage.
3. **A way to keep the push token's self-healing.** The token refreshes only by
   riding this same call. If the whole call is refused, the token stops
   refreshing with it, and the failure is visible once and then silent forever.

   Committing the token first does not solve this, for two reasons. It would
   leave a usable route pointing at a device whose stored sealing key is known
   to be stale, so the surface would keep accepting submissions that produce
   notifications nobody can open, which is the outcome this section exists to
   prevent. It would also make the call partly succeed, which contradicts
   §4.1a's requirement that outcomes be distinguishable.

   Instead, **on a mismatch, registration disables delivery and records the
   reason atomically, in the same commit that refuses the registration.** The
   token may be stored. What must not survive is a route that submit treats as
   deliverable. Submit then refuses with `key_mismatch` by reading that durable
   flag (§4.1a), and the flag clears only on re-enrollment. Nothing is
   half-applied: the call is refused, delivery is off, and both land together.

The third precondition is the easiest to miss. Refusing the call is the obvious
reading of "refuse visibly", and saving the token anyway is the obvious fix for
the problem that creates. That fix quietly restores the undeliverable path.

**The exit clears the fence and the stale evidence together.** Re-enrollment
writes a new sealing key and, in the same transaction, sets
`delivery_disabled = 0`, clears `disabled_reason` and sets the recorded
fingerprint to `NULL`. The old platform token may remain for a later refresh,
but it no longer carries evidence that it matches the new sealing key. A route
cannot be deliverable again until registration supplies a matching fingerprint.
Clearing only the flag would re-enable delivery against unchecked evidence.

**The first verification belongs at enrollment, and it is best done by
possession rather than by comparison.** At enrollment both halves exist at the
same moment: the device holds its keypair while the server writes its copy. A
device that seals a probe payload to its own key and opens it again proves that
it holds the secret. Comparing stored hex proves only that two renderings of a
value agree; a wrong but well-formed key passes the comparison and fails the
round trip. Possession is the stronger check, and it needs no read path at all.

That makes the stored-key read a convenience rather than a prerequisite: it is
needed for periodic re-verification, not for the initial one. The read path is
the expensive part, and the initial check is the one that matters for a device
whose copies never diverge.

The enrollment check also fails closed in a way a submit-time check cannot, and
this is the stronger argument for placing it there. At enrollment both halves
are present in one exchange, so a mismatch is unambiguous and the device is
still in the conversation to be told about it. At submit, a service the device
is not talking to discovers the mismatch, and its only option is not to send.
The user then sees a notification that never arrives, which looks like every
other silent failure on that path. One placement can report; the other can only
decline.

Registration-time comparison is still required for the case where the two copies
diverge later, for two reasons:

1. **Registration is the only frequent path.** Only the self-healing operation
   runs often enough to detect drift in the value that does not self-heal. A
   check on the enrollment path runs once, when both copies trivially agree.
2. **At send time there is nothing to compare against.** The device is not in
   the conversation, so the only detector is a failed decrypt on the user's
   phone, which cannot be attributed to a cause.

**The stored key must be readable before a sender can compose.** The
same-account lookup in §3.1b makes that prerequisite explicit and tells each
missing piece apart from the repair that fixes it. A nullable response would
merge "no target" with "target needs re-enrollment" at the first convenience
accessor, turning an operator action into a guess.

**The sealing key and the push token live in two tables with two writers and two
lifecycles, not in one registry.** The sealing key rides the enrollment
ceremony's device record; the push token rides the route table. Calling them
together "the registry" hides exactly the property that lets them disagree.

### 3.1b Same-account sender address lookup

`GET /v1/push/device/:x25519_pubkey_hex` is authenticated with a device bearer
token. The service selects the account's storage from that token's account
before looking up the device public key in the path, so the lookup cannot reveal
whether a device exists in another account. No new authorization argument is
involved: a current device may already submit a push to any device in its
account, and this read only supplies what that permitted submission needs: the
sealing key and which platforms have a route.

The response is a discriminated union, not a shape with nullable fields:

| response | meaning and repair |
| --- | --- |
| `{ state: "no_device" }` | The target is **not in your account**. This includes a device that exists in another account; it does **not** mean the public key is absent globally. |
| `{ state: "no_device", reason: "wrong_key_field" }` | The supplied value is the sealing key of a device in your account, not its X25519 transport key. Retry with that device's transport key. This optional field is only reported for a match inside the caller's authenticated account. |
| `{ state: "needs_reenrollment" }` | The target is in the account but has no stored `push_seal_pubkey_hex`, so it enrolled before sealing-key enrollment. Re-enroll with the key. |
| `{ state: "no_route" }` | The target has a sealing key but no deliverable route. Launch it and register a route. |
| `{ state: "no_route", reason: "delivery_fenced" }` | The target has routes, but every one is latched disabled (`delivery_disabled != 0`). A latched route survives a matching fingerprint refresh, so re-registering does not clear it; re-enroll the device instead. |
| `{ state: "ready", push_seal_pubkey, routes }` | The key and every deliverable `{ environment, platform_token }` route are present. |

`platform_token` in this answer is **not the phone's address**. It's a name for the
route that changes whenever the address does: `SHA-256("ck-push-route-v1" || 0x00 ||
environment || 0x00 || address)` as 64 lowercase hex digits. A sender uses it to tell
a new route from one that the service has reported as gone. With the address itself, a
device that is later removed from the account could go on alerting the phone from
another account.

`environment` names the platform that issued the token (§3.1). A reader accepts
any well-formed name (1–32 of `a-z 0-9 _ -`), so that a new platform's routes
don't wait for every computer to be updated. Which names exist is the service's
decision; it refuses others with `bad_environment`.

**`no_route` with a reason and `no_route` without one are different states with
different repairs**, and the difference is easy to overlook:

```text
delivery_disabled = 1                        -> no_route + delivery_fenced
                                                Fenced. Re-registering does not clear it.
                                                Repair: re-enroll the device.

seal_key_fingerprint IS NULL, disabled = 0   -> no_route, no reason
                                                Unproven. Delivery is not fenced, but
                                                nothing has attested that the route
                                                matches a key.
                                                Repair: re-register the route.
```

A device lands in the unproven state immediately after re-enrollment, because
completing an enrollment always clears every stored route's
`seal_key_fingerprint`: a route must never keep attesting to a key the device no
longer holds. The fence lifts, and the evidence does not survive.

A client that rotates its sealing key can therefore observe its own ceremony
through this route instead of inferring it. Mid-rotation the lookup reads
`no_route` with no reason, and completion flips it to `ready`. A ceremony that
finishes without re-registering leaves the device unproven indefinitely, and
every notification is then sealed to a key nobody can prove is current.

A route is deliverable only when `delivery_disabled = 0` and its
`seal_key_fingerprint` is non-null. The lookup returns every deliverable route,
including both sandbox and production routes, because the sender knows its
target environment. It reports stored state only: it does not test liveness,
include a freshness field or consume a rate-limit bucket.

### 3.1c The route table

The schema is specified here rather than left to the implementation because
every column below is required by a rule elsewhere in this document. A schema
invented during implementation would omit exactly the columns whose absence is
silent.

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
| `environment` in the key | §4.1a class 3 | a token is only meaningful against its issuing environment; keyed on the token alone, the table cannot represent the case that produces `BadDeviceToken` |
| `registered_at_ms` | §4.1a's 410 rule | without it the timestamp comparison cannot be performed, and every stale death notice deletes a route that is currently correct |
| `registered_at_ms_int` | indexed queries | the string is the value of record; the integer is what an index can order. Without the mirror, queries that order or compare by registration time fall back to full-table `CAST` scans |
| `seal_key_fingerprint` | §3.1a | the comparison at registration has nothing to compare against without a stored previous value; `NULL` marks stale evidence cleared by re-enrollment |
| `delivery_disabled` + `disabled_reason` | §3.1a precondition 3, §4.1a `key_mismatch` | the mismatch refusal at submit reads this flag; with no persisted state the refusal is unreachable, which looks like coverage while being absent |

**One row per (device, environment), not per device.** A device that moves
between environments, such as a developer build replaced by a production one,
holds a different token in each, and both may be live for a moment. Keying on the
device alone would make each registration silently overwrite the other.

**This surface sets `delivery_disabled` and never clears it.** It clears only
when enrollment writes a non-null sealing key, which is the repair §3.1a names. A
surface that could clear its own fence would let a retry loop clear it.

**Every re-enrollment path MUST also clear stale evidence.** Re-enrollment
always invalidates every route fingerprint, whether it stores a replacement
sealing key or none: the evidence is about the old key, and the new enrollment
supersedes that key regardless of what replaced it. A non-null replacement also
clears the mismatch fence, and the next matching registration supplies fresh
evidence before the route can be deliverable again.

When evolving the surface, keep the order in which these two halves can ship:
**the fence is safe without its clearing, and the clearing is not safe without
the fence.** A fence with no exit costs one device its notifications until the
exit exists, and it shows the moment anyone tries the documented repair. An exit
with no fence clears a condition nothing can set, which cannot be tested and
looks complete.

The invalidation and fence-clearing rules, stated precisely because each clause
is a decision:

> Every re-enrollment MUST set `seal_key_fingerprint` to `NULL` for every route
> of that device, in the same transaction that writes the device row. Evidence is
> about a key; a new enrollment supersedes the old key regardless of what
> replaced it. When that enrollment persists a non-null sealing key, it MUST also
> clear `delivery_disabled` and `disabled_reason` for those routes.

1. **Fingerprint invalidation is unconditional.** An enrollment that writes no
   sealing key leaves the device with nothing to seal to, so an old route
   fingerprint cannot remain evidence of anything. §4.1a treats that absent
   stored key as a mismatch, and `NULL` prevents submit from treating the old
   fingerprint as permission.
2. **Fence clearing happens only for a non-null key, and does not depend on the
   key changing.** A non-null key gives a mismatched route a fresh chance to
   prove a match. With no key, clearing the flag would announce a repair that
   did not happen and discard the reason an operator would see; the route stays
   undeliverable through its `NULL` fingerprint either way. A device that
   re-enrolls with the key it already holds also gets that fresh chance: the
   fence is about disagreement between the two copies, not about key novelty.
3. **Every route of the device, across environments.** Routes are keyed
   `(device, environment)` (§3.1c) and the sealing key belongs to the device, so
   one mismatch disables each environment's route independently and one
   enrollment repairs all of them. Clearing only the row that tripped would leave
   a device half-repaired, with the surviving disabled row invisible until
   someone submits against that environment.
4. **Same transaction as the key write.** A fence clear that commits separately
   can land without the replacement key and re-enable delivery against the old
   stored key: the undeliverable state the fence exists to prevent, reached by
   the mechanism meant to repair it.

**The token is not part of the primary key.** Re-registration with a fresh
token is an update of an existing row, so `registered_at_ms` advances and the
410 rule sees it. Keying on the token would make every rotation insert a new row
and leave the old one behind: a route that no device will ever re-register and
nothing will ever delete.

### 3.2 Route death

**A route dies in the same transaction that tombstones the device:** not
afterwards, not by a sweep and not by a cross-service call.

This is why the surface lives on the rendezvous service rather than beside the
account service. Revocation there is already a single durable transaction: it
consumes the mutation token, fans out the tombstone, marks the device removed
and deletes its queued messages. Route deletion is one more statement inside a
transaction that already exists. Anywhere else it would be a cross-service call
at revocation time, and a call can time out.

Revocation (`revokeDevice`) deletes the device's `push_routes` rows, selected by
the device public key, inside that transaction, alongside device removal and
queued-message disposal. The key scopes the delete to that device while removing
every environment's row. A rollback restores the routes with the rest of the
revocation, and a committed revocation cannot leave a receive-side route behind.

**A device can delete its own route:** `DELETE /v1/push/route` with exactly
`{"environment":"<issuer>"}` and the device's own bearer token. The reply is
`{"ok":true}`, also when there's no such route, so the device can repeat it. It
deletes only that issuer's route of that device. An Android phone does this when
the person takes the permission for notifications away.

### 3.3 Route restoration

Death is immediate and unilateral. **Restoration requires the device to
re-register**, which it does on every launch and every foreground. No
server-side action can trigger it, because only the device can obtain a platform
token.

A restored grant therefore does not restore delivery until the app next runs.
The window is bounded by the app running, not by a launch, and is near zero in
practice.

**"Every launch and every foreground" includes the platform's own token-refresh
callback**, which fires without either. Read narrowly, the trigger list leaves a
device whose token rotated in place with a live app, a valid grant and a route
pointing at a token the platform has retired, and nothing in the launch and
foreground wording says to re-register.

**A prompt to re-register is deliberately not specified.** It could only reach a
device that already has a connection, and such a device re-registers on its own.
A prompt would make this surface's correctness depend on a message arriving,
where today the property is unconditional: the app re-registers whenever it
runs. An unconditional weak rule is better here than a conditional strong one,
because the conditional form invites a later reader to make the unconditional
half depend on it.

## 4. Submit

Submit is authenticated with the sending device's token (§5.1), rate-limited and
size-capped. The payload is opaque. Only iOS delivery through APNs exists today;
Android delivery through FCM is not yet specified (§8).

### 4.1 Size

**The sealed blob arrives base64-encoded and travels onward base64-encoded.**
The sealed-payload format specifies `cks` as base64, so accepting any other
encoding would put a conversion at this boundary: a place to corrupt bytes, with
nothing gained, on a value this surface is otherwise forbidden to interpret. It
is the one property of the opaque blob that this surface must agree on with both
ends.

**The size cap below is measured on the decoded bytes**, not on the encoded
string. Base64 inflates by a third, so a cap applied to the encoded form would be
silently 25% stricter than the one specified.

**The cap must also cover the whole emitted payload, not only the sealed blob,
and it does.** Apple's documented limit is 4096 bytes over the entire
uncompressed JSON body of an alert notification. `aps`, custom top-level keys,
key names and JSON syntax all count, so the sealed blob's own cap cannot bound
it. VoIP pushes are allowed 5120 bytes; this surface sends alert and background
pushes, not VoIP.

A maximum-size v2 or v3 blob base64-encodes to 2808 bytes, which leaves about 1280 of
the 4096 bytes for the rest of the JSON. The fixed alert title and body use a
small, constant part of that, and producers cannot add text to it. The
whole-body check remains defence in depth for future payload versions and
envelope changes.

Two properties of the whole-body check matter:

1. **The payload is serialized once, then both measured and sent.** A size
   computed from a reconstruction can disagree with what actually travels, and
   the disagreement stays invisible until the platform refuses a request this
   surface passed.
2. **The size is measured in UTF-8 bytes, not string length.** JavaScript string
   length counts UTF-16 code units and undercounts every non-ASCII character.
   That error is in the permissive direction, and it produces a notification
   that silently never arrives.

**The platform's own refusal is classified as well** (413 `PayloadTooLarge` →
`too_large`), as defence in depth rather than as the primary bound. Reaching it
means the local cap disagreed with the platform. That is not hypothetical: the
sealed-blob cap was once wrong by 15 bytes, in the permissive direction. That
refusal quotes no cap, because the local number is the one that just proved
wrong.

The normative cap is **2048 bytes of plaintext, measured before sealing**. The
sealed-payload format defines it, not this document.

**This surface cannot enforce the normative cap.** It sees only sealed bytes, so
its cap is necessarily a derived number.

**Version `0x01` is retired; its derived cap was 2097 bytes.** Its overhead is 49
bytes, measured against the sealer at three plaintext sizes (1 → 50, 100 → 149,
2048 → 2097) rather than computed from the primitives on paper. The overhead is
constant across sizes because the mode is unauthenticated-sender HPKE with a
fixed-length encapsulated key: 1 version byte + 32 bytes of encapsulated key +
16 bytes of AEAD tag = 49, with the version byte carried as associated data
rather than as extra ciphertext.

**Version `0x02` has a derived cap of 2105 bytes.** The frame is 1 version byte
(`0x02`), then an 8-byte sender key id, then the encapsulated key and
ciphertext. The plaintext cap is unchanged at 2048 bytes. The key id is the only
addition to the frame, so the overhead is 49 + 8 = 57 bytes and the cap is
2048 + 57 = 2105. A v2 frame shorter than 10 bytes cannot hold the version byte,
the key id and any encapsulated key, and is refused as too short. How v2 is
sealed is specified with the sealer, not here; this surface checks only the
layout above and forwards the frame unchanged. A maximum-size v2 frame
base64-encodes to 2808 bytes.

**Version `0x03` has the same 2105-byte cap.** It uses HPKE AuthPSK (§7.1) and
has the frame `0x03 || key_id (8 bytes) || enc (32 bytes) || ciphertext`.
Associated data is `0x03 || key_id`, and `info` is the ASCII string
`cortexkit-push-seal/v3/auth-psk`, without a terminator. The plaintext limit and
57-byte overhead are unchanged. As for v2, `callosum.push_submit` refuses a
frame shorter than 10 decoded bytes and otherwise forwards an admitted frame
unchanged. This is not a check that it can be opened. The submit fields, platform
messages and whole-body 4096-byte check are unchanged. Local acceptance is
announced by `push-seal/v3`; hosted and phone support deploy separately.

**`callosum.push_submit` refuses version `0x01` as an unknown version.** The
local refusal is `fed_bad_request` with the message
`params.sealed_payload_base64 has unknown version` and
`detail: {"reason":"unknown_version"}`. It is returned before any
network I/O, including for a frame at the former 2097-byte cap. The iOS client
no longer opens v1 frames, and the hosted surface's own refusal of v1 follows
the local one.

**A derived cap is correct only when it is measured.** Recompute it by
measurement at every version change rather than deriving it from a table of
primitives; an estimate made on paper was once wrong in the permissive direction
(see the revision history).

**This surface's cap MUST therefore be a function of the payload version byte,
not a fixed constant.** A derived constant ages: if the payload format changes
its overhead, a fixed number is silently wrong in one direction (refusing valid
messages) or the other (accepting messages the platform will drop). The version
byte is the only input available here that can carry that change.

Oversize is **rejected, never truncated**, and the refusal names the limit and
the observed size. Truncation is not a degraded delivery: the authentication tag
covers the whole ciphertext, so a truncated blob fails to open entirely and
renders as the generic pre-decrypt placeholder. On a lock screen that looks the
same as a phone that has not been unlocked since boot.

### 4.1a Distinct refusals, and no success for work that cannot happen

Submit MUST distinguish its refusals, and MUST NOT report success for work it
knows cannot happen. Every condition this surface can observe is a distinct,
named refusal, and each entry names what the caller may do about it:

| condition | refusal | caller's repair |
| --- | --- | --- |
| no route for the device | `no_route` | none at this surface; the device must re-register (§3.3) |
| sealed bytes over the derived cap | `too_large`, naming the cap and the observed size | compose a smaller payload |
| unknown version byte | `unknown_version`, naming the observed value | none; this surface has no measured cap for it |
| caller not authorised for this device | `not_permitted`; **not reachable on the submit path, see below** | none |
| delivery fenced because registration proved a key mismatch, or unproven because re-enrollment cleared stale evidence | `key_mismatch` | re-enroll when fenced (§3.1a); re-register after re-enrollment when unproven |
| submission rate limit reached | `rate_limited`, retryable | retry later |
| the platform reports the token inactive for this topic, and the route has not been re-registered since | `no_route`, after deleting the route in the same commit | the device must re-register |
| the platform rejects the token without proving it dead | `token_rejected`, not retryable and not deleting | none automatic; see below |
| the platform failed transiently or was unreachable | `upstream_unavailable`, retryable | retry with backoff; the route is not deleted |
| any other platform rejection, including auth and provider-token failures, payload-too-large and unrecognised statuses | `upstream_rejected`, naming the observed status, not retryable and not deleting | operator investigation |
| the platform call timed out or the outcome is unknown | `upstream_indeterminate`, retryable | retry; the submission may or may not have been delivered |
| this surface failed internally | `internal`, retryable, leaking nothing | retry |

**Fenced and unproven routes deliberately share `key_mismatch`.** Both mean the
route has no evidence authorising delivery. The device's own enrollment and
registration state already tells it whether to re-enroll or re-register, so
separate wire codes would add no actionable information.

**`not_permitted` is unreachable on the submit path, and that is correct.** A
caller naming a device outside its account gets `no_route`, because the scoped
lookup in §5.1 cannot see that device at all: there is no state in which the
surface knows the target exists and refuses it. `no_route` is also the better
answer. Distinguishing "not your device" from "no route" would confirm the
existence of a device in another account to a caller who cannot otherwise learn
it. The refusal stays in the table because the registration path can still
produce it.

**The catch-all row is the most important one, and it is deliberately the
default.** The table cannot be closed: the platform's refusal set is the
vendor's to change, and any response this surface has not listed must land
somewhere. **The only safe default is to refuse without deleting.** Deletion
requires positive evidence of death, and an unrecognised status is not evidence
of anything. A table that treats unknown statuses as deletable unsubscribes
healthy devices the first time the vendor adds a status code.

**Both rate-limit buckets are debited, or neither is.** The source bucket is
consumed before the target bucket can refuse, so a target-denied attempt would
otherwise still cost the caller one of its own tokens. Because this refusal is
retryable, a client following the documented repair would spend budget on every
retry for a delivery that never happened, and could lock itself out of targets
with plenty of headroom. That penalises a client for obeying the contract. The
partial debit is rolled back with the admission transaction.

**A storage failure during admission MUST NOT be reported as a rate limit.** The
rollback works by throwing out of the transaction, so the handler has to tell
its own denial sentinel apart from a real fault. Reporting a fault as
`rate_limited` sends a well-behaved client into a retry loop against a broken
surface: a refusal whose documented repair cannot work.

**`upstream_indeterminate` is not a kind of failure.** A timed-out submission may
have been delivered. Reporting it as failure invites a retry that duplicates a
notification; reporting it as success claims a delivery nobody observed. It is
its own outcome, and callers must treat a retry as possibly duplicate.

#### Three classes of platform rejection

The platform's rejections fall into three classes, not two. Treating them as two
is wrong in the direction that unsubscribes healthy devices. The classes below
are checked against the vendor's own documentation rather than inferred:

1. **Delete.** Only `410 Unregistered`, and only subject to the timestamp rule
   below. The documented meaning is "inactive for the specified topic", not that
   the device is gone.
2. **Retry.** `429` with a delay, and `5xx` after roughly fifteen minutes with
   backoff. The route is untouched.
3. **Neither.** `400 BadDeviceToken` and `400 DeviceTokenNotForTopic` are
   explicitly not retryable, and the vendor does not say they prove the token is
   dead. `BadDeviceToken` is what a perfectly healthy token returns when it is
   sent to the wrong environment, and it is also what a malformed or stale token
   returns. The response cannot tell them apart.

**Classifying class 3 as delete produces a self-sustaining outage that looks like
churn.** On an environment mismatch every route is deleted, each device
re-registers with the identical token, the next submission fails identically,
and the routes are deleted again. Nothing reports an error, the loop looks like
devices flapping, and the actual cause is one configuration value. This is the
environment hazard from §8 item 1, arriving through a different door.

So class 3 is refused, recorded and **left alone**. Deletion requires positive
evidence of death; "not retryable" is not that evidence.

The names above are Apple's. **Google's answers fall into the same classes:**

| Google answers | Reply to the sender | Route |
| --- | --- | --- |
| 200 | `{"ok":true}` | stays |
| 404 with error code `UNREGISTERED` | `no_route` | deleted, under the rule below |
| 403 with `SENDER_ID_MISMATCH` | `token_rejected` | stays: it proves a wrong project, not a dead phone |
| 429, any 5xx, or no connection came about | `upstream_unavailable`, retryable | stays |
| no answer in time | `upstream_indeterminate`, retryable | stays |
| anything else: 400, 401, another 403, a 404 without that code | `upstream_rejected` | stays |

The reply carries the platform's HTTP status in `observed_status`, as for Apple.
A sender that shows it names the platform by the route's `environment`.

**Google's 404 has no time,** so the 410 timestamp rule can't apply. The service
notes its own time before it sends, and deletes the route only when the stored
row still has the same issuer and token and was registered before that moment.
Equality means "do not delete", and the sender gets `upstream_rejected` then. One
gap remains: an app that registers the same ID again in those few seconds loses
the route until its next registration.

#### The 410 timestamp rule

A `410` carries a timestamp: when the platform confirmed the token was no longer
valid. **The route MUST NOT be deleted if it was re-registered after that
moment.** The device may have obtained a fresh token and registered it while the
submission was in flight. Deleting on a stale `410` throws away a route that is
currently correct, and the device does not re-register again until it next runs.

**This imposes a schema requirement**: the route table MUST carry the wall-clock
time of its last registration, and the comparison happens in the same
transaction as the delete. Equality, an unparsable timestamp and a missing
timestamp MUST be treated as "do not delete".

**The timestamp alone is not sufficient, and a timestamp-only rule loses the race
it was written to win.** Two clocks are involved, the platform's and ours, and
nothing bounds their relationship, so "detect clock skew and decline" cannot be
implemented as an instruction. Worse, a delayed death notice for an old token can
carry a timestamp later than the registration that replaced it, and a
timestamp-only predicate then deletes the replacement.

**So the delete predicate MUST compare route identity, not only time.** The
submission carries the exact route it used. The delete applies only if the
stored row is still that same route, with the same environment and the same
platform token, and the timestamp comparison is a second condition rather than
the only one. Identity is a local, single-clock fact; time is a cross-clock
guess. **Where a local comparison and a cross-clock comparison can answer the
same question, the local one is the predicate and the clock is at most a
tiebreak.**

With identity in the predicate, the conservative direction costs at most one
undeliverable notification, while the other direction still costs a silent
unsubscribe.

**A do-not-delete outcome MUST still return a named refusal** rather than
success. The submission did not deliver, and reporting it as delivered is the
silent success this document exists to prevent.

**Known residual, stated rather than closed:** a route whose token is genuinely
dead can persist when the device re-registers the same token (an idempotent
re-registration does not advance the timestamp, by §3.1) or when re-enrollment
clears the disabled flag without a registration. Nothing then reclaims it until a
route-changing registration arrives. That leaks one stale row per departed
device; it is not a delivery defect, because submissions against it are refused.
Closing it needs a reclamation path that does not exist yet.

**Route identity therefore includes the environment**, because a token is only
meaningful against the environment that issued it. A route keyed on the token
alone cannot represent the case that produces `BadDeviceToken`.

**Registration MUST refuse an environment no gateway recognises** (`400
bad_environment`), rather than storing whatever string it is given. An
unrecognised value, such as `prod` for `production` or a capitalised spelling,
would otherwise register successfully and then fail every submission at the
gateway lookup with `internal`, which is retryable. The client would retry
forever against a route that can never work, spending rate-limit tokens on each
attempt, after being told at registration that everything was fine. Registration
is the only point where the caller can still act on it.

Three refusals on this surface share one shape worth naming, because it will
recur: **a refusal whose documented repair cannot succeed.** The other two are a
retryable rate limit charged for a delivery that never happened, and a storage
fault reported as a rate limit. Whenever a refusal is marked retryable, ask what
the client does next and whether that can ever work.

**There is deliberately no `route_dead` refusal.** It would contradict §3.2:
death is immediate and unilateral, so a dead route is deleted rather than kept in
a dead state. A surviving but dead route is a state this model does not have,
and naming a refusal for it would invite an implementer to create it.

**`key_mismatch` at submit reads persisted state, not a comparison.** Submit has
no device to compare against, which is the whole of §3.1a's argument for putting
the comparison at registration. So registration writes the flag durably when it
detects the mismatch, and submit only reads it. A submit-time refusal with no
persisted state behind it is unreachable, which is worse than absent because it
looks like coverage.

**The two platform outcomes must not collapse into one.** A token the platform
calls invalid is permanent and deletes the route; an unreachable platform is
transient and MUST NOT delete it. Treating them alike in either direction is a
real defect: deleting on a transient failure silently unsubscribes a healthy
device, and retrying a permanent rejection burns quota forever against a token
that will never work.

**A submission that returns success when no route exists is the defect this
section exists to prevent**, and it is the worst shape available here. The
caller believes a notification is in flight, the device receives nothing, and
nothing anywhere records a failure. It would also hide broken revocation: if
route deletion ever stopped working, a success-shaped submit without a route is
exactly what would conceal it.

**The boundary is what this surface can know.** Delivery is best-effort past this
point: the platform may drop a silent wake, the device may fail to decrypt, the
user may never look. Those are non-promises and belong in §4.5. They MUST NOT be
reported as an API success that means "accepted" when the caller will read it as
"delivered". A surface that cannot distinguish its own refusals from the
platform's drops has no observable behaviour at all.

### 4.2 Ordering

Submissions carry a monotonic per-question sequence, so a retraction cannot be
overtaken by the notification it retracts.

**The sequence MUST be read from durable state, not from a counter in memory.** A
counter re-derived at start reintroduces the inversion under a different name
and passes every test in which nothing restarts.

### 4.3 Collapse key

A submission carries a collapse key so a retraction can clear a notification
already delivered to the device.

**The key is per asking, not per question.** Deriving it from the question's
identity is the obvious implementation and is wrong in both directions:

- reused across askings, a stale retraction kills the notification for a
  question that was asked again and is live;
- absent, a retraction cannot clear what is already on the screen. Withdrawal is
  a common outcome rather than an edge case, so this is the ordinary path.

Both failures are silent. The stale retraction is the worse one: every
component behaves correctly, the retraction that does the damage is itself
correct, and the result is a notification that never appears.

### 4.3a Implemented submit request and APNs payload

`POST /v1/push/submit` requires a device bearer token and exactly these JSON
keys, with `expires_at_ms` required only for `confirmation_waiting`. Unknown
keys or missing required keys are bad requests (HTTP 400). There is no
compatibility path for the earlier `title` and `body` fields, and producers never
send notification text.

| Key | Contract |
| --- | --- |
| `x25519_pubkey_hex` | Target device: 64 lowercase hex characters, in the authenticated account. |
| `environment` | Selects the target's enrolled route, unchanged. |
| `sealed_payload_base64` | Sealed blob, validated against its version-derived cap. |
| `kind` | `delivery`, `thread_update`, `room_mention`, `notice`, `notice_summary`, `confirmation_waiting`, `retraction`, or `resolved`. |
| `collapse_id` | 1..64 bytes of printable ASCII (space through tilde), sent as `apns-collapse-id`; producers use the ask id allocated for this specific request for a decision. Asking the same question again allocates a new ask id, so stale retractions cannot replace the new notification (see §4.3). |
| `interruption_level` | `active` or `time-sensitive`; required even for silent kinds, which only accept `active`. |
| `expires_at_ms` | A decimal string of Unix milliseconds, strictly in the future and at most five minutes ahead, because the CortexKit service ends each of these confirmations after 285 seconds. Required for `confirmation_waiting`; an unknown key for every other kind. A card that waits longer is a `delivery`, which has no end of its own. |

The hosted service builds all notification text. For alert kinds the title is
the fixed string `Alfonso`, and the body is fixed per kind:

| Kind | Body |
| --- | --- |
| `delivery` | `A decision needs you` |
| `thread_update` | `An ask has an update` |
| `room_mention` | `You were mentioned in a room` |
| `notice` | `You have a new notice` |
| `notice_summary` | `You have new notices` |
| `confirmation_waiting` | `A confirmation is waiting` |

`notice` carries one user notice and `notice_summary` the hourly attention
summary. Their real title and text travel only inside the sealed payload, for
the phone to show after opening it. The fixed body above is what the phone's
push service displays when the phone cannot open the payload. Both kinds accept
either interruption level.

`confirmation_waiting` is a visible hint to open the app, not an approval
card. In the notification sent to the phone, the computer name, opaque request
reference and exact expiry ride only inside the sealed payload. The hosted
service uses the submit request's `expires_at_ms` for delivery only: it sets
the `apns-expiration` header to `floor(expires_at_ms / 1000)` so the APNs
expiry is no later than the request deadline.

When the request ends, withdraw the alert with an existing silent kind
(`retraction` or `resolved`), the same sender-chosen opaque collapse id and
a newer sealed event stamp. The withdrawal has no `expires_at_ms`, so the
alert deadline cannot prevent the withdrawal from being sent. Removal of an
alert already shown is best effort.

Alert JSON is `{"aps":{"alert":{"title":"Alfonso","body":"<fixed body>"},...}}`.
It uses `apns-push-type: alert` and priority 10. Retractions and resolutions use
`{"aps":{"content-available":1},"cks":"<sealed blob>"}`, with no alert or
mutable-content, `apns-push-type: background`, and priority 5 as APNs requires.
Both classes carry the collapse header. The service measures the exact
serialized JSON against APNs's 4096-byte cap before sending it.

Alert budgets are `push-src:<sender>`, 120 per hour, and `push-dst:<target>`, 480
per hour. Silent budgets are the separate `push-src-silent:<sender>` and
`push-dst-silent:<target>` buckets with the same limits, so neither class can
starve the other. The target's budget is larger, so that one computer that sends too
much can't keep the others' messages from a phone. For the selected alert or silent class, its source and
destination buckets are debited together or not at all. Typed refusals use the
HTTP 200 `{ok:false,error,retryable,...}` envelope; success is `{ok:true}`, and
APNs 410 remains `no_route`.

### 4.3b The message to an Android phone

For a route with `environment: "fcm"` the service sends the same submit request
as a data message. The submit request and its refusals don't differ, so a sender
needs no knowledge of the platform.

```json
{"message": {
  "fid": "<platform_token>",
  "data": {"v": "1", "kind": "<kind>", "level": "<interruption_level>", "id": "<collapse_id>", "cks": "<sealed blob>"},
  "android": {"priority": "HIGH", "ttl": "604800s"}
}}
```

- **There's no `notification` member.** With one, Android would show the fixed text
  without starting the app, and the real text could never replace it.
- **Every value in `data` is a string.** `v` is the version of this shape. An app
  ignores a message with another version, and ignores members it doesn't know.
- `cks` is the sealed blob in standard base64 with padding, as for Apple.
- **`priority`** is `HIGH` for the alert kinds and `NORMAL` for `retraction` and
  `resolved`.
- **`ttl`** is seven days. For `confirmation_waiting` it's the whole seconds left
  until `expires_at_ms`, rounded down, at least `1s`.
- **No `collapse_key`:** Google limits such messages to one every three minutes
  after a burst. The app uses `id` as the notification's tag instead.
- **No `direct_boot_ok`:** before the first unlock after a restart the app has
  neither its keys nor its storage.
- The service measures the exact JSON it sends against 4,096 bytes and answers
  `too_large` above that.

The service's own notices about the account name no computer and carry nothing
sealed. They use
`"data": {"v": "1", "server_notice": "<notice kind>", "id": "<notice ULID>"}` with
`HIGH` and seven days. The kind is `device-approval-v1`, `device-removal-v1`,
`device-merge-v1` or `account-deletion-v1`. The service sends one only while the
request waits for an answer. A decision sends no message: it reaches the app as a
signed notice over its connection to the service. For each of these kinds, and for
one it doesn't know, the app shows `A security action is waiting for review` and
reads the signed notice from the service.

**The app draws every alert itself.** `kind` and `id` stand outside the seal, so
only what it can open may change a notification that is already there. It opens
`cks` with the same code and keys as every sealed message, and compares `id` with
the ID that the sealed text carries for its kind, such as `askId` for a question
and `notificationId` for a card or a confirmation:

| What it finds | What it does |
| --- | --- |
| an alert that opens, with the same ID | shows its real title and text |
| an alert that doesn't open, or with another ID | shows the title `Alfonso` and the fixed text of the kind (§4.3a), word for word; if a notification with this `id` is already there, leaves it as it is |
| the same with an unknown `kind` | uses the fixed text of `notice` |
| a replay of a message that it has already handled | nothing |
| an alert older than, or as old as, the newest event it knows for this item | nothing |
| `retraction` or `resolved` that opens, with the same ID | removes the notification with this `id`, and remembers the event time |
| `retraction` or `resolved` that doesn't open, or with another ID | nothing |

Google doesn't keep the order of messages, so an alert can arrive after its own
withdrawal. The event time inside the sealed blob decides, compared for each item
and computer. `confirmation_waiting` is the exception, because its alert and its
withdrawal come from different clocks: once ended, it stays ended until
`expires_at_ms`. The app may forget an event time after 30 days.

The samples in [`test-vectors/push-fcm-v1/`](../test-vectors/push-fcm-v1/README.md)
pin the routes, the messages, the answers and what the app does. For the last,
use [`push-fcm-v1.1/reader.json`](../test-vectors/push-fcm-v1.1/README.md): it
shows how a confirmation and a settled question really end.

### 4.4 Alerting is required through kind

Every submission explicitly selects an alert or silent kind; there is no default.
Retractions and resolutions are silent, and requesting `time-sensitive` for
either is a bad request. The retract wake must be attempted on every retraction,
not only when the sender guesses the app is in the background.

### 4.5 What this surface promises

**A delivery attempt, not a withdrawal.** Silent wakes are best-effort on iOS and
may be dropped under low power. On Android they wait until a sleeping phone next
wakes up. So push cannot guarantee a retraction at all.

The device's reconciliation on open is the guarantee; push is the fast path.
Reading the retract endpoint as authoritative produces exactly the interface this
feature exists to prevent: a notification for a question that is already dead.

## 5. Gating

**Route existence is the grant.** Registering a route requires the calling
device's grant, and revoking the grant deletes the route in the transaction that
already runs (§3.2).

A second permission check at submit time is deliberately not specified.
Permission to call and permission to receive look identical today, and they
diverge at exactly the moment that matters: a grant revoked while a route
survives. One fact that cannot disagree with itself is better than two facts
that must be kept in sync.

**That argument holds only under the conditions below**, because it is a claim
about a transaction rather than about a policy. If any of them fails, the design
has not removed the synchronisation bug; it has renamed it:

1. **Route deletion and grant revocation are one durable commit.** Not a delete
   plus a best-effort call, not a delete plus a sweep, and not a background
   reaper. A reaper reintroduces exactly the window this rule claims to close,
   and it does so invisibly, because the reaper's own logs look healthy.
2. **Nothing else writes the route table.** A second writer can recreate a route
   after revocation, and route existence is then no longer evidence of anything.
3. **Registration stays grant-gated.** Route existence is equivalent to a grant
   only if a route cannot be created without one.
4. **Grant validation and route creation serialize with revocation.** The other
   three conditions do not imply this one, and without it the argument fails on
   its own terms. A registration that validated a live grant and then lost the
   race to a revocation would create a route after the revocation committed.
   Route existence would then mean "a grant was live a moment ago", which is not
   what this section claims.

   The device need not be malicious or even aware. It is simply a device that
   has not yet learned it was revoked, which is the normal case: §1 states that
   a revoked device learning of its revocation is a courtesy, not a control.
   **The racing registration is the expected behaviour of a well-behaved client,
   not an edge case.**

   Conditions 1 to 3 are necessary but not sufficient. This one closes the
   window; the first three only ensure there is a single window to close.

**What this rule does not cover:** it removes the receive-side check only. It
does not authorise an unauthenticated or wrongly scoped sender. A caller must
still be authorised for the account and device it submits for (`not_permitted`,
§4.1a). "Route existence is the grant" is about the recipient's permission to
receive, never about the sender's permission to send. Reading it as both would
let any authenticated daemon notify any device with a route.

### 5.1 Who may call submit

The sender presents **its own device token**, the same credential every other
authenticated route on this service takes. There is no separate submit
credential. A second credential is a second thing to rotate, revoke and get
wrong, and the device token already carries the account binding this check
needs.

**The rule: a caller may submit only to devices in its own account.** The
account is read from the verified token, never from the request body. Anything
else is `not_permitted`.

**Account scope is the whole boundary, by choice.** Within one account any device
may notify any other. A second receive-side grant would reintroduce exactly the
synchronisation bug that §5 refuses, so the conclusion stands.

The reasoning behind it needs care. A device that can run a tool on your computer
is not meaningfully restrained by being unable to make it buzz. That holds along
the device-to-device axis and says nothing about the device-to-human axis, which
tool execution does not reach at all: a notification reaches a person, not a
machine.

**A device can still put an alert in front of the phone's owner.** Any device in
an account can make a sibling's phone show an alert in the operating system's own
voice, at a moment when the reader has no context. The alert does not name the
sending device: its title is the fixed `Alfonso` and it has no subtitle. A
compromised device in the same account can therefore send a notification that
the phone's owner cannot tell apart from one sent by their own computer. The
alert text is limited to the fixed body for its kind, but the sealed payload
content is not.

**Attribution is available to operators only.** Each platform submission has a
persisted audit record naming the verified submitting device and the target.
Per-submitter and per-target hourly rate limits bound the number of submissions.
This answers "which device did this" for an operator after the fact. Neither the
audit record nor the limits identify the sender to the person holding the phone.

These three properties hold, though none of them makes the sender visible in the
alert:

1. **The enrolled name is bound into the enrollment proof.** `EnrollPopContext`
   carries `device_name` among its fields, and the proof covers their canonical
   serialization, so a device cannot enroll under a name it did not sign for.
2. **A compromised device cannot change its enrolled name.** Renaming requires
   re-enrollment, and both enrollment routes demand an account credential, which
   a device token reaches neither of. The name is chosen by the device at
   enrollment, so its integrity is bounded by access to the account credential.
3. **No caller-authored alert text reaches Apple.** The title is fixed and the
   body comes from the service's fixed kind table, so a holder of a device token
   cannot forge alert text through request fields. The sealed payload remains
   caller-produced content and is not constrained by those fixed strings.

**What the boundary must stop is the cross-account case**, and it is not
hypothetical. An account id is a caller-supplied string on this surface, the
service creates per-account storage for any id it is handed, and a device key
can exist in two accounts at once with neither able to see the other. A submit
that trusted an account named in the body would let any enrolled device on the
platform notify any other. That is phishing delivered through a channel the
recipient has every reason to trust, since notifications from this surface look
the same on the device as ones their own machines sent.

**The check is therefore: verified token → account → route lookup scoped to that
account.** Scoping the route lookup to the account is what makes the check
structural: a caller cannot name a device outside its account, because the
lookup cannot see one. **Do not implement this as a comparison between a token
account and a body account.** Someone can later "simplify" such a check by
trusting the body, whereas a scoped lookup has no body field to trust in the
first place.

#### The condition that makes a token-borne account id trustworthy

Everything above rests on one assumption: **the account id inside a verified
device token was not chosen by its holder.** If enrollment let a caller name its
own account, the scoped lookup would work perfectly and hand that caller another
account's devices. The boundary would be structurally sound and completely
bypassed.

So this is a numbered condition, like the four in §5:

1. **Enrollment fixes `account_id` from a signed account credential**, never from
   the enrolling client's request. The rendezvous service checks the account
   JWT's signature against the account service's JWKS, with the issuer and
   audience pinned, and reads `account_id` from that signed payload.
2. **Enrolling into an existing account requires that account's authorisation**,
   which is the same credential. A caller cannot mint one for an account it does
   not control.

**Condition 1 is enforced by the account service**, which issues those
credentials; this surface only verifies them. It is a dependency between
services, the kind that breaks silently when the other side changes, so it is
written here as a dependency rather than assumed as a property.

## 6. Content rules the sender and receiver must keep

This surface cannot enforce either rule (§2). They are recorded here because the
surface is where someone will look for them.

### 6.1 Display only; look up the item before acting

Version 1 carried only an item identifier because it did not authenticate the
sender. Starting with v2, the sealed payload can also carry what the phone
displays: the title and text of a question or notice, or the computer's name
(§4.3a, §4.3b). A payload that opens authenticates the paired computer for
display, not for taking an action on the item.

A tap loads the item by its id from the person's own computer. Nothing in the
payload is trusted for an action on that item. Session ids, project names and
workspace paths are not payload identifiers.

### 6.2 Version discriminant

The frame carries its own version. The relay checks the version and length
(§4.1); the phone checks that the frame opens in the mode named by its version.
A v3 seal does not change what an alert kind may carry or display. The phone
may show text from the seal only after it opens and the usual kind and item
checks pass (§4.3a, §4.3b). If it lacks the secret or cannot open the frame, it
uses the same fixed text or silent handling as for a v2 alert that does not
open. It does not try v2 on a v3 frame or change its stored keys or secrets
because a frame failed to open.

## 7. Threat model for this surface

| threat | mitigation | enforced by |
| --- | --- | --- |
| forged notification | authenticate the sender before showing sealed text; a tap loads the item from the person's own computer, and the payload authorizes no action | daemon and device (§6.1) |
| payload read in transit or at rest in the cloud | sealed to the device; opaque here | sealed-payload format |
| service substitutes its own sealing key | once a phone has acknowledged a key, the sender uses only that key; the service supplies routes, not a replacement key | sender (§2, §7.2); does not protect older phones using the hosted key |
| recorded alerts opened after the public-key exchange is broken | v3 also needs the secret shared with that phone, which the service never gets | sender, vault and phone (§7.1, §7.3); v2 recordings do not have this protection |
| revoked device keeps receiving | route dies in the tombstone transaction | this surface (§3.2) |
| retraction overtaken by its own notification | durable monotonic sequence | this surface (§4.2) |
| stale notification survives its question | per-asking collapse key, and device reconciliation on open | both (§4.3, §4.5) |
| oversized payload silently truncated | reject, naming limit and observed size | this surface (§4.1) |
| forged banner content rendered by the OS | the service's alert text comes only from the closed `kind`; the phone shows payload text only after an authenticated v2 or v3 seal opens | sealed-payload format and this surface (§4.3a, §6.2, §7.1) |

### 7.0 Two implementation traps

**A recipient context is stateful. Construct a fresh one for each open
attempt.** RFC 9180 defines an HPKE context as managing a nonce sequence so that
a nonce is never reused across plaintexts, and each open advances that sequence.
The same section states that a sender context must not be used for decryption,
or the reverse.

A second open against a context that has already been used therefore fails even
with the correct key, and the failure looks the same as a wrong key.

This matters wherever a reader tries more than one key, for instance during a
recipient-key rotation window. The natural optimisation is the one that breaks
it: build the context once and loop over candidate keys. A reviewer would not
flag that change, and the symptom arrives months later as "rotation is broken",
with diagnosis pointed at the key rather than at the context. The RFC's
definition of the context as stateful is the argument to cite against that
optimisation.

**An envelope names what it was sealed by, never what it was sealed to.** In
both v2 and v3 the key id names the sender's key. The phone has no hint of
which of its own keys sealed a payload and tries its retained recipient keys
with fresh contexts. A sender can still be using an older phone key that the
phone acknowledged to it, so the phone keeps that key as specified in §7.2.

### 7.1 Sender authentication

**Payload v1 (retired) did not authenticate the sender.** It was sealed with
ephemeral-sender HPKE (`OpModeS::Base`), which protects the ciphertext but says
nothing about who wrote it: anyone holding a device's public sealing key and a
route to its push service could mint a blob that opened cleanly on that device.

**Payload v2 does.** It is sealed in HPKE Auth mode with the sender's static key.
For prefrontal, the only producer, that key is `kem:mac-push`, held in the vault.
The envelope is `0x02 || key_id || enc || ciphertext`. The 8-byte `key_id` names
the sender key that sealed it. The phone learns the sender's public keys through
`push.sender_keys` and opens the payload with its own key plus the named sender
key, so a payload that opens proves the sender wrote it.

**Payload v3 uses HPKE AuthPSK** (RFC 9180 mode `0x03`) with the same suite as
v2. The phone opens it with its own sealing key, the public sender key named by
`key_id`, and the shared secret and secret id for that sender key (§7.3). The
service has neither a copy of the secret nor a choice in whether the sender
uses it. Breaking the public-key exchange alone does not open a recorded v3
alert. This does not hide the visible delivery metadata, protect past alerts
if their shared secret is taken, or stop a future active impersonator that can
break the signatures used to authenticate the direct session. Retiring old
keys and secrets limits what a later compromise can expose. The phone still
opens v2, so a forged v2 alert is possible if its authentication is broken;
tapping it still loads the item from the user's own machine (§6.1).

**Reusing the Noise IK static key as the HPKE anchor was considered and
refused.** The reason is a mechanism rather than hygiene. An HPKE recipient can
be used as a DDH oracle (eprint 2020/243, which states that the procedure also
applies in Auth mode), so making a key an HPKE participant exposes it to an
oracle that Noise's own security argument does not assume. Noise scopes its
analysis to keys used only with Noise protocols that share a hash function, and
JOSE-HPKE states the same restriction normatively. Differing KDF labels do not
answer this. Reopening this question needs
a published joint analysis of Noise and HPKE sharing a static key, not an
argument from domain separation.

**Key-compromise impersonation is a real property of Auth mode, not a defect
to be found later.** DHKEM auth mode does not survive compromise of the
recipient's private key: an attacker holding the phone's key can forge authorship
without ever holding the sender's (RFC 9180 §9.1).

For this surface that is acceptable. The phone is the sole verifier and the sole
relying party, so an attacker who holds its private key has already defeated
what the banner protects. It also provides deniability, which is the better
default for a personal notification: only the recipient can verify authorship,
and nobody can prove it to a third party.

**The consequence that will matter later:** this seal cannot serve as evidence
of authorship to a third party. If a future surface needs that, such as an audit
trail, a dispute or an attestation, key-compromise impersonation is exactly why
auth mode is insufficient. A signature over the plaintext is the shape that
works, at the cost of a domain-separated purpose tag that keeps it out of the
enrollment proof's message space.

### 7.2 What the phone acknowledges and what the sender seals

`push.sender_keys` lists the sender's public keys and an `ack_members` array
at the top of its reply. The array lists the members the phone may send in
`push.sender_key_ack` beside `keyIds`: first `["sealKey"]`, then
`["sealKey", "secretIds"]` when supported. An absent array allows neither.
An app ignores entries it does not recognize and sends no extra members.

Every ack replaces the previous note for that phone, including members that
are now absent. `keyIds` lists sender key ids (16 lowercase hex); `sealKey`, if
sent, is the phone's newest public sealing key (64 lowercase hex); `secretIds`,
if sent, maps acknowledged key ids to secret ids (16 lowercase hex). The
sender refuses the whole ack if a value is not canonical or if `secretIds`
names a key outside `keyIds`. It processes acks for the same phone in order.

The phone sends an ack once in each new session after reading and storing the
replies of `push.sender_keys` and, on a quantum-safe session, `push.secrets_read`. It
sends another on every open session as soon as its sealing key is replaced.
It reads the acknowledged keys and secrets back from the alert opener's store:
an ack says what can be used, not what the app last tried to write. It reports
the secrets it holds in every session, even one that cannot read new secrets.
A sender key with no secret still appears in `keyIds`, for instance after a
failed secret read or when the secret read has no entry for the key.

The phone keeps an old private sealing key until every still-paired computer
has received an ack naming a newer public key, and for **at least seven days**
after replacing it. There is no upper limit: a computer that has been offline
can still seal with the last key it noted. The minimum covers alerts still held
by the delivery services. This is separate from the seven days for retired
sender keys (§7.3). Both periods are at least as long as an alert's `ttl` (§4.3b),
and must grow with it.

For each phone, the sender chooses from the keys the vault currently serves,
newest first:

1. If its local Connected Devices announces `push-seal/v3` in
   `capabilities.provides`, choose the first acknowledged key with a secret
   and seal in v3.
2. Otherwise, or if no such key exists, choose the first acknowledged key
   and seal in v2.
3. If there is no acknowledged key in common, send nothing. After an older
   backup is restored, the sender may have to wait for the next phone session.
   Its health details say which seal each phone gets, or why it gets none.

No answer from the hosted service, including `unknown_version`, a different
sealing key or a missing route, causes a retry in v2 or erases anything
acknowledged. The sender distinguishes a local submit refusal from a hosted
one. It sends nothing to a phone no longer paired and can forget a phone's note
after it has been missing from complete target lists for 30 days. The first
ack after a new pairing replaces any note still held for it.

### 7.3 Vault operations for alert secrets

The vault advertises `push-psk/v1`. It creates a random 32-byte root in the
same write as a new `kem:mac-push:<n>` sender key. A key made without a root
does not get one later. The root follows its key through backup and restore
and never leaves the vault. The vault derives a separate secret for each phone:

```text
psk    = HKDF-SHA256(salt = empty, ikm = root, info = "ck-push-psk-v1" || fingerprint, 32 bytes)
psk_id = first 8 bytes of SHA-256("ck-push-psk-id-v1" || psk)
```

The labels are ASCII without terminators. `fingerprint` is the 16 raw bytes, and
the HPKE preshared-key identifier is the 8 raw bytes of `psk_id`.

These three operations are for `reserved:prefrontal` only:

| operation | result |
| --- | --- |
| `push.sender_keys_read {}` | `{keys: [{credential_id, key_id, public_key, has_secret}]}`, active keys newest first. This list, not settings, says which keys the sender may use and whether they have roots. |
| `push.sender_key_next {}` | Creates the next key and root and grants the sender `read` and `seal` in the same write. Returns `{credential_id, key_id, public_key, created}`. At most two keys are active; if an older key is still present, returns the newest without creating one. |
| `push.sender_key_retire {credential_id}` | Removes the named old key and root. Returns `{outcome: "retired"}` or `{outcome: "absent"}`; refuses to retire the newest key with `push_key_in_use`. |

The sender rotates yearly. It can retire the older key early once every phone
in a complete `callosum.push_targets_read` list has acknowledged the newer
key. An incomplete list is not proof; retire the older key no later than the
next rotation.

`push.secrets_read {}` is a vault query for paired phones only, not for apps,
computers or simulators. The vault takes the phone identity from the
`fed-phone:<fingerprint>` route, trusted only from `reserved:callosum`, not from
params. Its reply contains one entry per active sender key with a root:

```json
{"secrets": [{"key_id": "<16 lowercase hex>", "psk": "<43 unpadded base64url characters>"}]}
```

Neither the reply nor its secrets may reach logs, error text or disk on
the way to the phone, even if the request is cancelled or the session breaks.
The device keeps them with their sender keys in the alert opener's store,
protected by its sealing key, readable after the first unlock and not backed
up. When the sender stops listing a key, the phone stops acknowledging it but
keeps that key and its secret for **seven more days** to open alerts in flight.

The phone does not call `push.secrets_read` without the quantum-safe exchange
of fed-wire §3.11. If the session did not do that exchange, Connected Devices
refuses the operation with `fed_link_not_quantum_safe` before it reaches the
vault.

To seal in v3, the sender calls `credential.seal` for a `kem:mac-push:*` key
with `phone: {"fingerprint": "<32 lowercase hex>", "psk_id": "<16 lowercase
hex>"}`. `phone` is allowed only with the v3 `info` (§4.1), and that `info`
requires `phone`. The sender checks that the result starts with `0x03`. If the
vault refuses with `push_secret_unknown`, the secret id no longer matches
what the vault derives. The sender logs the fault, discards the noted secret
id only if it still matches the one sent, and seals this alert in v2. This is
a local vault refusal, not an answer from the hosted service.

## 8. Open items

1. **The APNs auth key and the environment hazard.** The key exists, is of the
   right class, and has been exercised against the live platform gateway. Two
   facts about it matter:
   - **The signer holds the key bytes, not a capability handle.** A vault record
     with a handle does not work here: the vault has no inbound network surface,
     so the hosted service cannot reach it. Revoking the key therefore means
     revoking it at the platform and rotating the service's secret; there is no
     handle to revoke.
   - **The key carries no environment marker.** A sandbox key used against a
     production build is accepted at submit and silently dropped, with nothing in
     any log this project owns to tell it apart from a quiet week. The
     environment in use was confirmed by exercising both gateways and reading
     which one refuses by name; until someone repeats that test, any other
     statement of the environment is only an operator's claim.

     **This hazard has a second exit, which §4.1a closes.** An environment
     mismatch also makes healthy tokens return `BadDeviceToken`, so a surface
     that treated that as proof of death would delete every route, watch each
     device re-register the same token, and delete them again. The first exit is
     silence; the second looks like device churn. One wrong value produces two
     unrelated-looking symptoms, and neither names the cause.
2. **The derived size cap** is resolved: the payload format is frozen and the
   version-to-overhead mapping is measured, not derived on paper (§4.1).
3. **Android** is unspecified. Nothing here is iOS-specific by intent. The
   plaintext cap is derived from observed question sizes rather than from any
   platform's payload limit, precisely so this surface does not become shaped
   around one vendor. Confirm this rather than assume it when a second platform
   arrives.

## Local account lookup: `callosum.account_read`

A local consumer can request `{"method":"callosum.account_read","params":{}}`
to read the account id from the daemon's loaded credential. Renewal and sign-in
update that credential; this query does not reload the bearer from storage.
It returns exactly `{"account_id":"…"}`; an expired bearer token still identifies
the account. A missing credential or
empty device token returns the typed `not_enrolled` refusal, while an unreadable
or invalid credential returns `credential_invalid`. When the cloud deletes this
computer's account, the daemon discards its credential and returns
`account_deleted` with detail `{"account_id":"…"}` until a new join succeeds.
A computer that was removed from its account has no credential either and returns
`not_enrolled`.
The query is local-only and
is refused to federation peers even if an expose list names it.
[`account-read-v1`](../test-vectors/account-read-v1/README.md) has every answer that says
something about the account.

## Local identity lookup: `callosum.identity_read`

Any local caller can request `{"method":"callosum.identity_read","params":{}}`
to read this computer's public identity. The reply is
`{"x25519_pubkey_hex":"…","ed25519_pubkey_hex":"…","fingerprint_hex":"…"}`:
the static X25519 public key, the Ed25519 public key this computer signs cloud
requests with, and the key fingerprint. When the signed account device list
names this computer, the reply also carries `account_name`: the same
display-filtered name `callosum.devices_read` serves as `self.account_name`.
The member is omitted when the name is unknown (this computer holds no signed
list for its selected credential, or the list does not name it); it is never
`null`, never an empty string, and never the fingerprint. A failed registry
read omits the member rather than failing the reply. Before the identity has
loaded the
reply is `fed_not_ready`, and an identity without its Ed25519 key returns
`fed_internal`. The values are public, but the operation has no
legitimate remote caller, so it is never federated, even when an expose list
names it.

## Local computer names: `callosum.computers_read`

This local-only query accepts the daemon-stamped `reserved:cingulate`,
`reserved:cerebellum`, `reserved:claustrum`, `reserved:plexus`,
`reserved:entorhinal`, `reserved:engram` or direct caller.
Other callers receive `fed_not_authorized`. The request params are `{}`
or `{"machine_ids":[...]}` with no more than 64 machine id strings. Other shapes
return `fed_bad_request`.

The reply is `{"self":{"machine_id":"…","fingerprint":"…","name":"…"},
"computers":[{"machine_id":"…","fingerprint":"…","name":"…"}]}`. `self` is
always present and uses the local daemon machine id recorded by Connected Devices
and the serving computer fingerprint. Its `name` is the one from
`identity_read.account_name`. Without that, for example when the computer has never
been in an account, it's the system's computer name, the same one that a phone gets
with the code on the screen. It's omitted if there's neither, and always when Callosum
is older than 0.1.2 and the computer has no name in an account. If there is no recorded
local identity or machine id yet, the read returns `fed_not_ready`.

`computers` contains effectively verified, paired computers with a machine id
bound at pairing. Tombstoned pairings and computers with no bound id are omitted.
Names are filtered for display and omitted when unknown, never replaced with a
fingerprint. When `machine_ids` is supplied, the array contains only matching
paired computers; unknown ids are absent. An empty filter still returns `self`
and an empty `computers` array. There is no watch.

Three callers receive additional members:

| Caller | On `computers` rows | Elsewhere in the reply |
| --- | --- | --- |
| `reserved:claustrum` | `connected`, `last_seen_ms` | — |
| `reserved:entorhinal` | `verified_by_person`, `introduced_by` | — |
| `reserved:engram` | `verified_by_person`, `introduced_by`, `same_account`, `connected`, `last_seen_ms`, `pair_again` | Optional `self.enrollment_id`, `self.account_id` and `self.left_account_id`, and the `removed` array below |

`verified_by_person` is always present for the last two. It is true only for a
locally verified pairing with a recorded ceremony, or for a computer that a person
confirmed on one of their other devices: one that was added by code, or from a phone.
A migrated trust bit or an organization grant is not evidence that a person confirmed
the computer, and neither is an introduction by another computer (fed-wire §3.12).
Up to version 0.1.20, a computer that was added by code or from a phone had `false`.
`introduced_by: {"fingerprint","name"}` is there only for a computer that was
paired through an introduction. It names the computer that introduced it, and it
stays when that one is unpaired here or removed from the account. `name` is the
introducer's name now while it's paired here, and otherwise the one it had at the
introduction, filtered for display; it's omitted if there was none.
`introduced_by` names only this one introducer. Never follow it from computer to
computer: after an unpairing and a new pairing two computers can name each other.
Pairing the computer by code here takes the member away, and `verified_by_person`
is true from then on.
`same_account` answers whether the paired key is a live, approved member of the
signed device list for the currently selected account credential. The local
roster already determines that the peer is a computer; the list's platform and
capabilities do not enter the membership check. With a matching list, a key
that is not a live approved member yields false. If this computer is not
enrolled, does not have a signed list for the selected credential yet, or cannot
read the registry, `same_account` is omitted.

`self.enrollment_id` is the string identifying this computer's own registration.
It comes from the live, approved row for this computer's key in the stored signed
device list for the currently selected account credential, using the same list
and membership check as `same_account`. It is omitted if this computer is signed
out or has been removed from its account, the matching list is not stored, the
list has no live, approved row for this key, or the id is empty. A pending join
or a list from another account does not supply the id. A list saved by an older
Callosum may need to be refreshed before the id is available.

`self.account_id` and `self.left_account_id` are for `reserved:engram` only. Both are
account ids as the account service gives them (26 characters), and never there together.
`account_id` is the account that this computer is in now. `left_account_id` is the one
that it isn't in any more, because it left by itself or was taken out. It stays until
this computer joins an account again. Neither is `null`: a missing member says nothing.
Both are missing if this computer was never in an account, after its account was deleted,
and with an older Connected Devices. So compare them with an account that you keep:

- `account_id` equals it: this computer belongs there.
- `account_id` is another one, or `left_account_id` equals it: it no longer does.
- Otherwise it isn't known. Change nothing.

Both come from the local store, so a restart, a locked vault or a service that can't be
reached takes none of them away. A computer that was taken out while it was off still has
`account_id` until it reaches the account service again.

`connected` says whether a session with that computer is up now.
`last_seen_ms` is when Callosum last heard from it, as a number in Unix
milliseconds; it's omitted until Callosum has heard from it. The time is not
stored, so after a restart it's missing for a computer that hasn't connected
again. Both are omitted while Callosum is still starting its peer connections.
Other callers' replies are unchanged.

`"pair_again":true` says that the pairing is over for the other computer, although
it's still saved here. The two can't connect until they are paired again, so don't
ask the person to turn that computer on. There are two reasons for it. This computer
was removed from the account and joined it again, which ends its pairings with the
account's other computers. Or the other computer has unpaired this one and said so
when this one last tried to connect; that isn't stored, so after a restart the member
comes back only with the next try. A missing member says nothing: Callosum before
0.1.15 never sends it, and a computer that is off can't say that it unpaired this one.

**Removed computers.** The reply for `reserved:engram` also has
`"removed":[{"machine_id":"…","fingerprint":"…","removal_id":"…","removed_at_ms":0}]`,
sorted by fingerprint: the computers that were taken out of the account. It's
always there, `[]` when this computer knows of none; only an older Callosum
leaves it out. The `machine_ids` filter applies to it too.

- Every entry is a removal that the account service signed. `removed_at_ms` is
  the service's time in Unix milliseconds, so it's the same on every computer.
  `removal_id` is the one that `device_removed.v1` and the vault's `tombstones`
  carry. A device that is only missing from the account's list never appears here.
- The optional string `enrollment_id` comes from the signed tombstone and is
  omitted if empty. A removal ended a registration only if both `fingerprint`
  and `enrollment_id` are equal. A missing member means unknown and is never a
  match. Don't compare any generation: the one of a removal counts removals and
  the one of a device list row rises with ordinary changes. There is no
  `generation` member.
- A row can include `"self":true` if the device requested its own removal, or
  `"self":false` if another device did. Only an explicit `false` qualifies as a
  removal by another device for backup deletion. When the signed tombstone has
  no known origin or verified values conflict, Callosum omits `self`. A removal
  receipt, a `retiring` status, or disappearance from the list is not proof of
  removal by another device.
- **The list may be incomplete.** It names only computers that are or were paired
  with this one and whose machine id was bound at the pairing. After the store was
  put back from an older copy, or moved to another computer, earlier unpaired ones
  can be missing.
- An entry goes away when the account lets the computer in again, also before it's
  paired here again. It says "no longer removed", not that a person wants the
  computer back in any other list.
- **A removal is of a key, not of a machine.** A computer that was set up anew has
  its old `machine_id` and a new `fingerprint`. If it's paired here, the removal of
  its old key isn't in the list. If it isn't, Callosum can't know. A reader that
  takes a computer off a list of its own does so only if the computer was put on
  that list before `removed_at_ms`, and acts on each `removal_id` once.

See `test-vectors/computers-read-v1.9/` for samples, and
`test-vectors/computers-read-v1.10/` for the account ids.

## Paired device names by fingerprint: `callosum.device_names`

This local-only query accepts only the daemon-stamped `reserved:cingulate`
principal. Every other caller, including a direct caller and an unstamped
caller, receives `fed_not_authorized` before `params` are read; `principal` or
any other member in request JSON cannot supply or change the caller. It is
never federated, even when a peer expose list names it.

`params` must be an object whose only member is `fingerprints`, an array of 1
to 100 strings, each exactly 32 lowercase hexadecimal characters. Duplicate
fingerprints are allowed and still yield one entry each. Missing `params`,
`params` that is not an object, a missing or extra member, an empty array or
more than 100 elements, non-string elements, and any string of another length
or containing uppercase or non-hexadecimal characters return `fed_bad_request`.

The reply is
`{"names":{"<32 lowercase hex>":{"name":"Ada's iPhone","class":"phone"}}}`
with one entry for each requested fingerprint that is a paired device on this
computer now and has a name. A fingerprint without a paired device now (never
paired, unpaired, unverified or suspended, or tombstoned) is left out, and a
paired device without a name is left out; a left-out fingerprint is never a
`null` value. `class` is `phone`, `app`, `computer`, `sim`, or `unknown` for a
paired device with no declared class. `name` is the stored device name that
`callosum.devices_read` serves for that device, filtered for display with
`display_safe`. It is omitted when the filtered name is empty or blank, or when
it equals the fingerprint: the reply never falls back to naming a device with
its fingerprint.

The store is read once on the blocking pool in one snapshot. A failed store
read or a failed blocking task returns `fed_target_unavailable`. There is no
watch. See `test-vectors/device-names-v1/` for samples.

## Local enrollment and credential operations

`callosum.enroll`, `callosum.login`, `callosum.device_remove`,
`callosum.device_removal_cancel` and `callosum.withdraw` let local clients use
the device key and cloud credential that the daemon holds, so the client never
holds them. All five are mutations. They accept only the daemon-stamped direct
caller, checked before params or secrets are read; other callers receive
`fed_not_authorized`. They are never federated. `params` must be an object
(`fed_bad_request` otherwise), and a daemon without rendezvous configured, or
still starting, refuses with `fed_not_ready`. Callosum runs these operations one
at a time, because enrollment, login and withdrawal share staged state.

- `callosum.enroll` starts an enrollment, or polls the one already pending. It
  replies `{"state":"active"}` once the credential is stored, or
  `{"state":"pending","enrollment","code","retry_after_s","poll_errors"}`
  while approval is outstanding. Starting needs an account token.
- `callosum.login` takes `{"device_token","account_signing_key"}`, verifies the
  signing-key pin, publishes both for the daemon, and replies
  `{"state":"active"}`. An empty device token is refused. A different signing
  key for the same account is refused with `fed_operation_failed` and
  `detail.reason: "account_key_mismatch"`; nothing is published. A different
  account is not compared with the old account's pin.
- `callosum.withdraw` takes `{}`, withdraws a pending enrollment of this
  computer, and replies `{"state":"withdrawn"}`.
- `callosum.device_remove` starts the removal of another device or removes this
  computer, and `callosum.device_removal_cancel` cancels a pending removal. Both
  take a required `code`; the first also takes `target`, `confirmed`,
  `account_token` and `rotate_token`, the second `removal_id`. Confirming a
  pending removal asks the person, so only `callosum.device_approval_answer` does
  it; `callosum.device_remove` with a `removal_id` is refused. Cancelling a
  removal also asks you to verify it's you, after checking the typed code,
  with the same question and refusal as `callosum.device_approval_answer`.
  The request is checked against the store before any
  cloud call, and invalid parameters or a refused check return
  `fed_bad_request`. Except when this computer removes itself, callosum first
  looks whether its device token is still valid by its own clock. Only if it
  isn't, callosum renews it, and refuses with `fed_target_unavailable` if that
  fails. The refusal has the same `detail` as a refused device approval:
  `cloud_code`, `http_status` and `retry_after_s`, the last two null if there is
  none. Its message says why in words, and when to try again.

A failure reported by the cloud or the enrollment client returns
`fed_operation_failed` with its message. For `callosum.device_remove` and
`callosum.device_removal_cancel`, `detail.reason` `unconfirmed` says that the
signed decision went out and the service didn't confirm it: it may have counted,
as for [a device approval](#local-device-approvals-callosumdevice_approvals_read-callosumdevice_approvals_watch-callosumdevice_approval_answer).
If `callosum.enroll` couldn't check that
the account's signing key comes from CortexKit (rdv-wire §3.3), it has
`detail.reason` `account_key_unproven` and a message for the person; nothing of the
answer was saved, and the same call can be made again. A local failure to complete the
operation returns `fed_target_unavailable`.

## Local computer join: `callosum.join_material`, `join_proofs`, `join_adopt`, `join_enroll`, `join_status`, `join_copy`, `join_cancel`, `join_accept_new_key`

These give `ck account` this computer's half when it adds the whole computer to an
account with one sign-in and one approval (a "computer pair" in CortexKit Account
device approval). `ck account` holds the account machine key and drives the cloud
requests; this computer's keys stay in callosum. The terminal form is `ck callosum
join material|proofs|adopt|enroll|status|copy|cancel`, with JSON in on standard input
(material, proofs, adopt, enroll) and one JSON object out. Its exit status is 0 on
success, 3 when the step is refused, and 4 when the daemon, vault or cloud did not
answer, so the same call may pass later; on 3 and 4 it prints
`{"error":{"code","message","detail"?}}`, also when the input is refused.

The operations follow the rules of the section above: direct caller only,
never federated, run one at a time with enrollment, login and withdrawal. A refusal
is `fed_join_refused`; an unanswered vault, store or cloud is
`fed_target_unavailable`. Every `fed_join_refused` carries `detail.reason`, one of
this closed list. `detail` keeps its other members, such as `enrollment_id`.

| `detail.reason` | Meaning |
| --- | --- |
| `already_joined` | This computer is signed in to an account. `join_material`, `join_adopt` and `join_enroll` name it in `detail.account_id`, so `ck account` can add only the account key if the person signs in to that same account. Older versions leave `account_id` out. |
| `already_waiting` | An enrollment is already saved here and waits for approval. |
| `no_machine_key` | The vault has no account machine key under that id, or doesn't let callosum read it. |
| `no_material` | No join material or proofs are kept here for this step. |
| `mismatch` | The request is about another computer, key, account, name or join. |
| `invalid_request` | The request is malformed. |
| `ended` | The join was cancelled or refused, or it expired. |
| `account_key_mismatch` | The account has another signing key than the one this computer knows. |
| `account_key_unproven` | This computer couldn't check that the account's signing key comes from CortexKit ([rdv-wire §3.3](rdv-wire.md), "Account key certificate"). Nothing of the answer was saved, the join stays saved, and the next `join_status` tries again. The message is written for the person. |
| `already_active` | The join was approved, so the computer is in the account and the join can't be stopped here. Only `join_cancel` is refused with this reason. |

The boundary is the local user: any program the person
runs can call them, and the vault signs with the account machine key for any such
program.

From `join_material` or `join_enroll` until the join ends (installed, ended, or cancelled), an
ordinary `callosum.enroll` or `callosum.login` is refused with
`fed_operation_failed`, so the join cannot install over another sign-in, nor
another sign-in over the join.

- `callosum.join_material` takes exactly `{"machine_key_id"}`, the vault id of
  this computer's current account machine key, `signing:ck-account-machine:<n>`
  (`n` a positive decimal with no leading zero). Callosum reads that key from the
  vault itself and keeps the id. It replies `{"rendezvous_url",
  "x25519_pubkey_hex","ed25519_pubkey_hex","platform","push_seal_pubkey_hex",
  "capabilities"}`. `rendezvous_url` is the https base this computer's device
  half uses; the registration goes there. The push-seal key is staged and stays
  the same on every retry until a join is adopted or cancelled. It refuses when
  a join is already waiting (with `detail.enrollment_id`), when this computer is
  still in an account, and when the vault holds no key under that id, so `ck
  account` calls it before the sign-in page opens.
  If a join or an ordinary enrollment is saved here, callosum asks the cloud about
  it once before it refuses. One that is over, for example because it was cancelled
  on another device, is dropped, and the call goes on. If the cloud doesn't answer,
  the call returns `fed_target_unavailable`. For an ordinary enrollment that still
  waits, the message names `ck callosum withdraw`, which gives it up.
  If this computer has a credential, callosum first asks the cloud once whether
  it still counts, for at most 5 seconds. If the computer was removed or the
  account was deleted, this computer signs out of it and the call goes on. An
  expired credential of a computer that is still in the account still counts. If the cloud doesn't answer, the call returns
  `fed_target_unavailable` and nothing changes.
  Half a sign-in doesn't count, and the join replaces it: the store knows an account
  and the vault has no credential, the credential is of another account than the
  store's, or the store knows neither the account nor its key. That is so after a
  trust import, or after an older copy of the store was put back. If the store has
  the account's key, a sign-in to that account must still present it. A credential
  that was saved with another key of the same account refuses the call with
  `account_key_mismatch`. The way on is then `join_accept_new_key`, and after it this
  call again.
- `callosum.join_proofs` takes exactly `{"machine_key_id","account","flow_id",
  "challenge_id","nonce","expires_at_ms","server_eph_x25519_pubkey",
  "pair_approval_fingerprint","metadata_sha256","machine_ed25519_pubkey_hex",
  "name"}` and replies `{"device_ed25519_sig_hex","device_x25519_proof_hex"}`.
  Callosum builds both possession lines itself, over its own keys and the staged
  material, and refuses when the machine key id is not the one material was staged
  for, when the machine key is not the one the vault holds under it, or when the
  fingerprint or metadata hash it recomputes differs. Before replying it records
  the challenge, account, machine key and name it signed for. It keeps the last
  four, so a registration whose reply was lost stays adoptable after a retry with
  a new challenge.
- `callosum.join_adopt` takes exactly `{"status","enrollment",
  "device_enrollment_token","challenge_id"}`. Select exactly those four members:
  take the first three from the registration reply and the challenge id from the
  registration request. Do not send the machine bearer or retry delay. It accepts
  only a `pair` view of this computer's own keys and platform whose account,
  machine key and name match what
  its proofs for that challenge signed for, and only while this computer has no
  credential. It checks the handed-over device bearer against the status route
  before saving the view durably as this computer's pending enrollment and
  replies `{"enrollment_id","already_saved"}`. Adopting the same enrollment again
  replies `already_saved: true`; a different enrollment under that id is refused.
- `callosum.join_enroll` takes exactly `{"account_token","signin_context"}`, the token of
  a person's fresh sign-in and the context that the account service issued with it. It
  enrolls only Connected Devices, for a computer whose account machine key works
  already, so nothing of the steps before is needed. Both values are secrets: callosum
  saves neither, and no reply or log line repeats a part of them. The caller makes sure
  that the sign-in is of the account that the machine key belongs to; callosum
  compares the account's signing key if it still knows that account. It replies
  `{"state":"active","enrollment_id","account"}`, or `{"state":"pending","enrollment_id",
  "code","activate_after_ms"}` if another device has to approve it. `enrollment_id` is
  always a ULID. A service that approves nothing may not name one; then a finished join
  gets an id made from the account's id, which names nothing on the service, and versions
  before 0.1.7 answer with an empty string. `code` is
  the 12-digit code to compare, in three groups. At `activate_after_ms` (decimal string,
  unix milliseconds) the computer joins by itself. `join_status` and `join_cancel` go on
  from there as for a pair, and `join_accept_new_key` works, too.
  Beside a join or an enrollment that waits already it is refused with
  `already_waiting` and its `enrollment_id`, after callosum has asked the cloud about it
  as `join_material` does. There is no id if `join_material` was called and no join is
  saved yet. An enrollment that a person started with `callosum.enroll` stays that
  person's: `join_status` and `join_cancel` refuse it with `already_waiting`. If the cloud
  refuses the sign-in, the call is refused with `ended`, and `detail` also has
  `cloud_code` (or `null`) and `http_status`. A cloud that is busy or doesn't answer is
  `fed_target_unavailable`. If the answer got lost, the same call goes on with the same
  request. Versions without this operation answer with exit status 1, empty standard
  output, and `ck-callosum: unknown join step 'enroll'` on standard error. Samples
  are in `test-vectors/join-enroll-v2/`.
- `callosum.join_status` takes `{}` and runs one status round of the saved join,
  collecting and installing the credential once its view is `active`. A pair's
  view reports `access_ready` only once both halves are in, so this half does not
  wait for it. It replies `{"state":"pending","enrollment_id"}` or
  `{"state":"active","enrollment_id","account"}`, and with no join saved, how the
  last join ended: `active` again, or `fed_join_refused` with
  `detail.enrollment_id` for a join that ended (cancelled, refused or expired);
  `{"state":"none"}` when no join has run since the last `join_material` or `join_enroll`. A cloud
  that does not answer is `fed_target_unavailable`, with the join kept. If this
  computer still knows the account from an earlier sign-in and the account's signing
  key has changed since, the call is refused with `account_key_mismatch`. The join
  stays saved until the person accepts the new key, or removes this computer from
  the account on another device; the next `join_status` then answers `ended`. Nothing
  else polls a saved join, so `ck account` calls this each time it checks its own
  half. While the daemon is running, a call before the saved join's poll delay
  elapses answers `pending` without another cloud request.
  `ck callosum join status --with-waiting-date` sends `{"with_waiting_date":true}`
  instead of `{}`. Only that opt-in adds `activate_after_ms` to a `pending` reply
  (a decimal string of Unix milliseconds, as in `join_enroll`). A successful
  poll uses the date in its reply, which may move earlier or later even when
  `state_version` stays the same. During the poll delay, or when the cloud
  asks the daemon to wait without supplying a new view, the date is the last one
  saved, not a deadline the cloud just confirmed. A failed poll, including a
  malformed cloud reply without the date, still reports an error, not the saved
  date. The CLI retries with `{}` only on the exact parameter refusal an older
  local service returns before polling; its pending reply has no date. A lost
  reply or a successful reply without a date does not cause a retry, since status
  may have collected the credential. Without the flag, the request and all
  replies are unchanged for strict readers. See
  [samples](../test-vectors/join-waiting-date-v1/README.md).
- `callosum.join_copy {}` is read-only and has the same callers as `join_status`.
  `ck callosum join copy` reads no input and exits 0 with `{"device_copy":"v1 <copy> <counts_since_ms>"}`,
  or `{}` when the local service did not supply the copy information.
  `ck account` copies the text unchanged into `CK-Device-Copy` on
  `POST /v1/device/pair/challenge` only; `/v1/device/pair` does not read it.
  Versions without `join copy` exit 1, with empty standard output and
  `ck-callosum: unknown join step 'copy'` on standard error. See
  [samples](../test-vectors/join-copy-v1/README.md).
- `callosum.join_cancel` takes `{}` or `{"enrollment_id"}` and stops the join.
  With `enrollment_id` it stops only the join that is saved under this id. If
  another request waits, of whatever kind, or one that can't be read, the call is
  refused with `mismatch`, with the waiting one's `enrollment_id` in `detail` if
  it's known, and nothing changes. If none waits, it replies `{"cancelled": false}`;
  a join that isn't saved yet has no id, so its staged key stays. An id that isn't
  one is `invalid_request`. The command is `ck callosum join cancel --enrollment
  <id>`. Samples are in `test-vectors/join-cancel-v1/`. Versions before this member
  refuse it with `invalid_request`. Without the member any join is stopped. Before
  adopt the call forgets
  the attempt and discards the staged push-seal key; after adopt it withdraws the
  saved join from the cloud, which discards the key with it. It replies
  `{"cancelled": true}`, or `false` when there was nothing to stop. A join that a
  person has approved can't be stopped: the computer is in the account by then. The
  call is refused with `already_active` and `detail.enrollment_id`, and the join
  stays saved. `ck account login --pair` finishes it, and removing the computer on another
  device takes it off the account.
  A join also ends here alone if what is saved about it can't be read, if how it
  stands in the cloud can't be read, or if a key of its half-saved sign-in is gone
  for good. The reply then has a `note` that sends the person to the list of
  devices on another device. A vault that doesn't answer is
  `fed_target_unavailable` and ends nothing.
- `callosum.join_accept_new_key` takes `{}` and accepts the new signing key of the
  account that this computer was signed out of, or whose sign-in it lost. A person
  runs it as `ck callosum join accept-new-key`, and only if support told them to: an account's
  key is made once and never changes. No message names the command. Callosum first asks the
  person to verify that it's them. Where the computer has no prompt for that, it
  refuses with `fed_operator_typed_confirmation_required`, and the call is
  repeated with the `confirm` token from `detail` after a typed yes. A declined
  or failed confirmation is `fed_operator_confirmation_refused` (exit status 3)
  with the [reason](#why-a-confirmation-is-missing) in `detail`, and changes
  nothing. Callosum then forgets only the key it kept for that account, runs one
  status round of the saved join and answers as `join_status` does. With no join
  saved it replies `{"state":"none"}`, and the person runs `ck account login --pair`. It
  asks nothing if no key is kept for the saved join's account. On a computer that
  is signed in it is refused with `already_joined`.

## Adding this computer by code

These steps require a direct local caller and are never federated. `ck account`
uses `ck callosum join new-*` with one JSON object on standard input and one on
standard output. `request` is a canonical Universally Unique Lexicographically
Sortable Identifier (ULID). The messages are base64url without
padding; see [Adding a computer with one code](add-computer-wire.md).

| Step | Input | Reply |
| --- | --- | --- |
| `new-start` | `{request, machine_key_id, machine_public_key, name, system, connect_only}` | `{m0, material}` with the same public material as `join material`. Starts a fresh code, replacing an earlier one unless an approval is still waiting. Asks the person to verify before showing a code unless the computer is known to be fresh. |
| `new-code` | `{request, find}` with the four digits the service uses to find the request | `{digits, qr, expires_at_ms}`. The twelve digits and QR text are private while the code lives. |
| `new-message` | `{request, m1}` | `{m2}` if the answer matched, otherwise `{used_up: true}`. An answer uses up both forms of the code, even when it fails. |
| `new-approval` | `{request, m3}` | `{m4, account, by, by_fingerprint, works_with, waits_until_ms}` after saving, `{m4}` if the approval could not be saved, `{declined: true}` for a no, or `{used_up: true}` for an unusable request. |
| `new-accept` | `{request}` | `{accepted: true}` on the first or a repeated acceptance; `over` if the approval has ended. Acceptance does not shorten the waiting time. |
| `new-stop` | `{request}` or `{request, ended: true}` | `{}`. Stops the code; only `ended: true` also ends this request's saved approval. Send it when the account service says the request was declined, ended or is gone, not when merely closing the page. |
| `leave` | `{}` | `{"left":"<account id>"}`. Confirms locally, then takes this computer out of its account, or ends its saved approval while it is still waiting. |

`new-start` asks the person at this computer once, unless the computer is known to be new.
It's new if it was never in an account, was never paired, and Fonsos and Projects (0.1.190
or later) answers `agents.ever_here {}` with `{"ever":false}`. Any other answer, and none
within five seconds, means that the person is asked.
That yes also covers the next codes, when one was used up or got old: each has to start
within a minute after the one before ended, and an hour after the yes it's asked again.
A saved approval or `leave` ends it. `new-start` can refuse with `not_confirmed`, `too_many_codes` (with
`detail.retry_after_s`), `in_other_account`, or `already_connected` (the last two
with `detail.account_id`). A waiting sign-in with the same keys does not stop
the code. With `connect_only`, the computer is already in its account; the
exchange can add pairings but never enrolls it again.

`join proofs` takes `request` for the add-by-code path. `join adopt` still has its
ordinary input shape: the enrollment id must be the approved request, and the
account and collected signing key must match the saved approval. Neither step
uses an ended approval. The credential can be collected before `new-accept`,
but no pairings or sharing are granted before acceptance and the waiting time.

In the reply of `new-approval`, `by` is the name of the device whose person approved
this computer, and `by_fingerprint` is that device's fingerprint.

`join status --with-new` sends `{"with_new":true}` and adds `new_needs_confirm`
and, for a saved approval, `works_with` (entries of
`{name, fingerprint, connected}`),
`waits_until_ms` (Unix milliseconds or null) and `accepted`. The plain reply does
not have these members. `connected` is true only while a connection to that
computer is established.

`ck callosum join leave` asks the person at this computer to verify it's them.
It removes this computer from the account service, signs it out here, and ends
its pairings with the account's devices as `unpair` would. An entry already gone
at the service counts as removed. A running add-by-code exchange ends as well.
While a saved approval waits, `leave` ends it without granting access and stops
any pending enrollment for it. If that enrollment is already active, it is
collected with its approved signing-key pin and then removed. `ck account`
ends the add request itself at the account service.

Exit 3 reports `not_confirmed` or `not_in_account`. If a last-approver warning
appears after confirmation, run the command again to review it. Exit 4 means
the operation cannot continue now; retry the same command. If that is an answer
of the account service, the refusal has `detail` with its `cloud_code`, the
`http_status` and `retry_after_s` (seconds, or null), for example `rate_limited`
after too many tries in an hour. A confirmation
lasts one day and only for that account and enrollment. Once the leave is
finished, a retry returns the same `left` account so that `ck account` can
finish its part after an interruption. Starting a new join replaces that
answer, even if a new code has been shown but has no saved approval yet.

## Local device approvals: `callosum.device_approvals_read`, `callosum.device_approvals_watch`, `callosum.device_approval_answer`

These operations require the daemon-stamped direct caller and are never
federated, including when a profile exposes callosum management. Desktop and
terminal clients hold no device key or cloud credential and make no cloud calls.

`callosum.device_approvals_read` is a query with `{}`. It fetches the account's
pending enrollment and removal views with this computer's credential, checking
account ownership and reconstructing the fingerprint and code from full device
keys. It replies `{"approvals":[...]}`. If the service lists requests that callosum
can't read, for example because they need a newer version, the reply also has
`unreadable`, their number. They don't hide the others, their names and codes are
never shown, and the member is absent when there are none. Tell the person that so
many more wait, and that a newer version of CortexKit or their phone can show them.
A computer that has never enrolled replies
`{"approvals":[]}` without a cloud request; the watch uses the same snapshot.
Missing credentials for a previously enrolled computer still report a failure.
Each card has `kind` (`join` for an
enrollment, including replacement, or `removal`), `id`, `device_name`, `platform`,
`revision` (the non-secret canonical decimal view version), `created_at_ms`, `automatic_hold`, and
either `activate_after_ms` or `execute_after_ms`. Removal cards also carry
`fingerprint` and `code` (12 ASCII digits). Join cards carry neither: the person
approving a join must prove they compared against the code shown on the
joining device itself, and displaying it here would let them copy it without
comparing, so the retype would prove nothing. The fingerprint is left out too,
because the code is derived from it: any local program reading the card could
compute the code and answer without a person comparing. A client recognises its
own join by `id`. This is the same rule as QR
pairing, where this computer never displays the pairing confirmation words. A
client must ask for the code shown on the joining device and must never display
a code for a join.
A lost device has no screen to compare against, so a removal retype only
confirms the deliberate choice of that device. Cloud times remain decimal
strings; callosum does not judge expiry with its wall clock. Enrollment cards
also carry `predecessor` (null or the cloud's replaced-device identity). A
whole-computer join additionally carries `computer_pair: true`; other cards
omit that member. Names and platforms pass through `display_safe`. Approval of
this computer's own token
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
An existing cached snapshot for the current account is sent immediately. An
account change discards the previous account's cache and triggers a new read;
a late reply from the previous account is ignored. After the last subscriber
leaves, no further cloud reads start; an already-started read may finish. The
cache survives for 30 seconds for reconnects, then is discarded.

Accepted pending or resolved device-approval, removal and merge control notices
(`docs/rdv-wire.md` §5.7), and card-relevant committed registry changes, invalidate the
shared snapshot. Registry invalidation compares membership, display names and
platforms, enrollment lineage/generation, and account/key bindings. Candidate
addresses, presence timestamps, transport sequences and replayed registry or
notice versions do not refetch. While subscribed, a five-minute
backstop also refreshes it. A cloud failure logs a warning and leaves the
watch open. With a last snapshot for the current account, it keeps that snapshot
and waits for the next trigger or backstop. Without a snapshot it retries with
backoff from five seconds up to one minute, and a new subscriber requests a
read unless one is already in flight. It does not invent an empty list.
Cancellation, route teardown, module draining or process shutdown
ends the watch with `StreamEnd`. Production-generated notice sequences for both
local inventory watches are in `test-vectors/local-management-watches-v3/`.

`callosum.device_approval_answer` is a mutation taking
`{"kind":"join"|"removal","id":"<ULID>","decision":"approve"|"cancel","code":"<12 digits>","revision":"<decimal>"}`.
Use the card's [canonical uppercase ULID](rdv-wire.md#36-approval-before-a-new-computer-gets-access)
as `id`.
The optional `revision` is the value from the card the person answered. When
present it must match the freshly fetched card, or the daemon returns
`fed_bad_request` with `detail.reason: "card_changed"` and asks the caller to
refresh before any prompt or action proof. The CLI always sends it; older
desktop clients can omit it. An answer naming a card that is no longer pending
gets `fed_bad_request` with `detail.reason: "not_found"`, and one that names a
request that callosum can't read gets `detail.reason: "unreadable"`. Nothing is signed
that callosum doesn't fully understand.
`code` is required for a join approve and for both removal decisions, and
optional for a join cancel: the joins worth cancelling are the ones the person
did not start, whose screen they cannot see, and cancel only refuses entry, so
it is a safe default-deny. If a code is given on a join cancel it is still
checked, so a mistyped code does not silently pass. The operation fetches the
current pending views without renewing or signing, finds the card, recomputes
the expected code from the full device keys independently of the card fields,
and compares the typed code before any prompt, signature or network write. Code
input may include CLI-style hyphens and surrounding whitespace. A missing code
where one is required, a mistyped code, and a code given on a join cancel that
does not match are all `fed_bad_request`; nothing is sent. A code that doesn't
match carries `detail.reason: "code_mismatch"`; a missing or malformed code
carries no reason. Apps decide on `detail.reason`, never on the message
(`device-approval-ops-v1.6`). Approval then calls
the daemon's `operator.confirm` with kind `enrollment` on the original route, with the summary `Let "<name>" (<platform>) join your
account?` for a join and `Remove "<name>" (<platform>) from your account?` for a
removal; name and platform pass through `display_safe`. Any refusal, error, backoff or cancellation before
submission sends nothing. That includes a computer that can't ask at all: the typed
code names the device, not the person, so it never stands in for the confirmation.
(Until 0.1.12 it did where the daemon reports `unsupported_platform`.) Such a
computer can't approve; the person answers on another device, or sets the prompt up.
Cancelling a join never prompts. Cancelling a removal asks `Keep "<name>"
(<platform>) in your account? Somebody asked to remove it.` For `rotate-token`,
it asks `Leave the sign-in of "<name>" (<platform>) as it is? Somebody asked to
replace it.` A typed code
does not replace this confirmation, even when the computer can't ask. See
[the removal cancellation examples](../test-vectors/device-approval-ops-v1.9/).
After consent, callosum renews possession if needed
and submits the signed cloud action (`authorize` for removal approval). It
reconstructs and checks challenge bytes locally and retries once with a fresh
challenge when the cloud reports the challenge expired or spent. Success replies
`{"approval":<card>}`; callers refresh the pending list afterward. Once submission
starts, route loss cannot guarantee that the cloud did not apply the action.

Missing configuration is `fed_not_ready`. Network, invalid cloud data and local
credential failures are `fed_target_unavailable`, never a successful empty list.
If the signed decision went out and the service didn't confirm it, the refusal has
`detail.reason` `unconfirmed` (`device-approval-ops-v1.7`): the decision may have
counted, so the caller MUST read the list again and MUST NOT show it as failed.
`fed_target_unavailable` without that detail means that no decision went out.
Cloud refusals use `fed_device_approval_refused` with detail `cloud_code`,
`http_status`, and `retry_after_s`. For the approval of a join, `cloud_code`
`activation_pending` means that the account has no room for another device:
nothing was decided, waiting doesn't help, and the same join can be approved
again once a device has been removed. Operator failures use
`fed_operator_confirmation_refused` or `fed_operator_confirmation_backoff`,
with `detail` as in [Why a confirmation is
missing](#why-a-confirmation-is-missing). At the Locked safety level the daemon refuses
without prompting (`operator_presence_unavailable` with reason `app_only`);
that refusal is `fed_operator_app_only`:
`This computer's safety level allows this change only from the Alfonso app.` Invalid kinds, unknown/non-pending ids, malformed
or extra params and bad codes use `fed_bad_request`. Non-direct callers get
`fed_not_authorized` before accessing a credential or the network.

`ck callosum devices list`, `approve [join|removal] <id>` and
`cancel [join|removal] <id>` call these operations through the daemon; the kind
may be omitted when the id is unambiguous. They accept no key, credential or
control URL flags. For a join approve the CLI prints the card without a code and
prompts `Type the 12-digit code shown on the joining device: `; for a join
cancel it asks `Cancel the join request from "<name>" (<platform>)? [y/N] `
and sends no code. For a removal it prints the card including its code and
prompts `Retype the 12-digit code to remove "<name>": `. Initiating another
device's removal uses a fresh human sign-in token file (see
`callosum.device_remove` above). Published samples are in `test-vectors/device-approval-ops-v1/`;
`device-approval-ops-v1.4` adds the card `revision`, and `device-approval-ops-v1.5`
adds the refusal reasons of `fed_bad_request`. `device-approval-ops-v1.6` adds
those of a missing confirmation, `device-approval-ops-v1.7` a decision that
the service didn't confirm, `device-approval-ops-v1.8` requests that callosum
can't read, and `device-approval-ops-v1.9` the question before a removal is
cancelled.

The regular `devices_read` and `devices_watch` remain local-only snapshots with
no network I/O. They carry no `self.pending_approvals` member: approval notices
store receipt identities, not a locally queryable pending-card list, so no
reliable pending count exists.

## Rename this computer: `callosum.rename`

Direct callers (`ck` and the trusted desktop app) may call
`{"method":"callosum.rename","params":{"name":"Studio"}}` on the local
management channel. This operation is never federated and does not prompt.
It changes only this computer's push-rendezvous registry name, not its account
service label. The name must occupy 1 to 64 UTF-8 bytes and must not contain
control characters, surrogate code points, or `|`.

A computer not signed in to an account refuses with `fed_rename_not_signed_in`
without a cloud request. The daemon otherwise sends `PUT /v1/device/name`
with just `{"name":"Studio"}` and this computer's device token. Any 2xx
returns `{"name":"Studio"}` locally, including when that was already the
registry name. If another device of the account is called so, the account
stores a numbered name, and the reply has that one: `{"name":"Studio-2"}`
(rdv-wire §3.5.1). So show the name from the reply, not the one that was typed.
Other computers learn a changed name from the signed registry.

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
    "quantum_safe": true,
    "since_unix_ms": 1792500000000,
    "last_seen_unix_ms": 1792500001000,
    "away_since_ms": null,
    "subscriptions_live": 2,
    "release_build": true,
    "app_version": {"version": "1.1", "build": "553", "seen_ms": 1792500000000}
  }],
  "self": {
    "fingerprint": "fedcba9876543210fedcba9876543210",
    "account_name": "Studio",
    "account_joined_ms": 1792490000000,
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
`device_class` is the roster declaration (`phone|sim|app|computer|unknown`), not a name
or learned platform. `trust` is `tombstoned` when the durable/transient tombstone
gate or roster tombstone applies, or when the account that named the device last
doesn't list it any more, otherwise `verified` for local Verified or org
Member, otherwise `suspended` (including Pending, Revoked, Suspended and Dissolved).
It is also `suspended` for a computer whose pairing ended because this computer was
removed from the account and joined it again, while that computer is in the
account's list and no session with it is up. The two have to be paired again
([`devices-computer-returned-v1`](../test-vectors/devices-computer-returned-v1/README.md)
has such a row).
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
fingerprint, filtered for display the same way as the top-level
`unpaired_hub.name`. The member is omitted when neither names it; unlike
`unpaired_hub.name`, it never falls back to the fingerprint.

`self.own_app` says whether Alfonso on this computer may join the account by
itself with `callosum.companion_authorize` (see "Each computer's own Alfonso
after adding by code"). Read it before that call, which needs the app's keys:
`continue` while nobody has pressed Continue here yet, `ready` when the app can
ask. It is omitted when this computer wasn't added with a code, and once the
account has answered `companion_not_allowed` for this stay in the account. It
stays `ready` after a successful call, so that the app can repeat a join that
broke off. See `test-vectors/own-app-state-v1`.

`self.catching_up` is there from the moment at which this computer is back in its account
until it has heard from the others, or until the person goes on without them
([how it ends](#when-caught-up-comes-after-a-removal)). Meanwhile this computer doesn't use
the permissions that the person gave for all computers, because one of them may have been
taken away on another computer. `began` says how the waiting began: `returned` after a return to the
account. Another word can come; then don't say that the computer was away. `since_ms` is when
it began. `waits_for` names computers
with `fingerprint` and, if the account has one, `name`. If `one_is_enough`, an answer from
any one of them ends the waiting; otherwise all of them have to answer. It's `[]` until the
account's list has arrived. `because` says what holds the answer up:

| `because` | Meaning |
| --- | --- |
| `off` | Not enough of them are connected. They have to be switched on. |
| `not_joined` | Enough are connected, but they use another main computer. The answer travels over a shared one, so this computer has to join first. |
| `asking` | The answer is on its way. It takes seconds, unless the main computer itself is off. |

`callosum.shared_permissions_use {"use":true}` ends the waiting without them. What that gives
up is in [its contract](#use-the-permissions-without-waiting-for-the-others). Samples are in
[`catching-up-v1`](../test-vectors/catching-up-v1/README.md).

When two computers each chose themselves as hub and disagree, a client can
compare when they joined the account: the one that joined later has the larger
`account_joined_ms`. `account_joined_ms` is an optional Unix millisecond JSON
number (like `since_unix_ms`) on rows of `devices[]` with
`device_class: "computer"`, and on `self`. It is never `null`.

On a `devices[]` computer row it comes from that device's `enrollment_id` in
this computer's stored account device list (`rdv_registry_platform.enrollment_id`
for a device the signed list currently names, and only while that list is bound
to the selected credential's account). On `self` it comes from this computer's
own row in the same list; if the list has no own row, it comes from the stored
device credential's join record when that record is active and names an
enrollment id for this credential's account. The member is omitted when there
is no id, when the device is not in the current account device list (for
example after removal, or when the stored list belongs to another account), or
when the id is not a canonical ULID: 26 characters of uppercase Crockford
base32 with a first character from `0` to `7`. The time is the first 48 bits of
that ULID, minted by the account service; it is never guessed from local
clocks, pairing dates or removal records, and it is separate from
`since_unix_ms`.

A computer that was removed from the account and joined again has a new
`enrollment_id`, so it gets the later join time; that is intended, and such a
computer counts as having joined later. `account_joined_ms` does not change
between reads unless the stored list or credential record changes, and
`callosum.devices_watch` sends a notice when `account_joined_ms` on a computer
row or on `self` appears, disappears or changes. See
`test-vectors/hub-conflicts-v1/cases-v1.2.json` for a conflict reply with both
times and one computer without a time.

A computer that was paired through an introduction (fed-wire §3.12) has
`introduced_by: {"fingerprint":"<32 lowercase hex>","name":"studio"}`, the
computer whose introduction made the pairing. It stays when that one is unpaired
here or removed from the account, and a pairing by code here takes it away. `name`
is the introducer's name now while it's paired here, and otherwise the one it had
at the introduction. It's omitted if there was none. It names only this one
introducer. Never follow it from computer to computer: after an unpairing and a
new pairing two computers can name each other.

The top-level `missing_links` lists the pairs of this computer's paired computers
that aren't paired with each other:

```json
{"left":"<32 hex>","right":"<32 hex>","state":"waiting","waiting_for":"person","on":"<32 hex>"}
```

`left`, `right` and `on` are fingerprints of rows in `devices`. The order of
`left` and `right` means nothing. The member is omitted when no pair is missing.

| `state` | Members | Meaning |
| --- | --- | --- |
| `not_paired` | | They aren't paired, and no introduction runs |
| `waiting` | `waiting_for`, `on` | This computer introduces them to each other |
| `refused` | `reason`, `on` | The last introduction ended without a pairing. `on` refused, with a `reason` of fed-wire §3.12 |

For `not_paired` and `refused`, offer the person `callosum.introduce`.

| `waiting_for` | What `on` still needs |
| --- | --- |
| `connection` | It isn't connected to this computer, or its answer is on the way |
| `person` | Somebody has to answer its question, there or on a phone or in the Alfonso app that is paired with it. Phones and apps that came through the introducing computer don't get the question. If the computer in `on` has no others and no screen, nobody can answer. Run `ck callosum remote-pair allow <introducing computer> --add-classes computer` there, or pair the two by hand |
| `account` | It hasn't got the other computer in its account's device list yet |
| `update` | It's connected, but its version of Connected Devices doesn't know introductions |

If both computers still need something, the entry names what a person can do
something about first: `person`, then `update`, `connection` and `account`. The
words change by themselves as things move on, for example from `update` once that
computer runs a newer version. A pair about which nothing is known isn't listed:
two older computers that were never introduced, while neither has told this one
with whom it is paired. Samples are in
[`test-vectors/introduce-v1.1`](../test-vectors/introduce-v1.1/README.md).

When the stored choice names a computer that is not verified and paired here,
`hub` is `null` and the top-level `unpaired_hub: {"fingerprint":"<32 lowercase hex>","name":"Workshop","reason":"never_paired"}`
identifies that computer. The name comes from the account's device list, falling
back to the fingerprint. `reason` is `removed` when the account removal still
counts, `unpaired` when a local unpairing is recorded and no account removal
counts, or `never_paired` when neither is recorded. `never_paired` also covers a
pairing that ended before this version. Otherwise `unpaired_hub` is omitted,
including when a paired hub is only missing its TLS pin. See the
[inventory examples](../test-vectors/hub-conflicts-v1.3/README.md).

Tunnel, carrier, transition time and live subscription count use the same
`HealthState` entries as health.check. Tunnel values are `established`, `dormant`,
`dialing`, `awaiting_dial`, `away`, or `closed:<reason>` (health's `unpaired` and
`fed_suspended` membership labels become closed reasons); `carrier` (`direct|relay`) is
absent without an active session. `quantum_safe` is `true` when that session's
hellos carried the second key exchange (fed-wire §3.11) and `false` when they
didn't, because the other side doesn't know it or one side has it switched off
(`/devices/quantum_safe_link`). It is absent without an active session, too, and
never says anything about an earlier or later one. A roster-only peer without a runtime reports
`closed:not_running`, transition time `0` (no recorded transition), no carrier,
and zero subscriptions. `closed:restore_unconfirmed` means that this computer's
store was restored and may not know that the device was removed or unpaired since. Its
`trust` stays `verified`, but it is refused until the account's list names it or it is
paired again. Every device shows it while a copy of this computer still counts for the
account (see `replacement/v1`). For another computer, that means to unpair this computer on it and then
to pair the two again. `since_unix_ms` is the live tunnel transition time, not a
pairing date; the roster does not persist a per-peer pairing timestamp, so
`paired_at_unix_ms` is not included. A ceremony counter is not a wall-clock
time, and QR-only audit history is not a durable date for every pairing.
`last_seen_unix_ms` is null until the session driver
authenticates a nonempty inbound record; it updates even when that record's
plaintext ends partway through a federation frame, excludes idle, outbound,
empty and rejected records, and survives reconnects and tunnel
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

`batch_left_out` is on the row of a connected computer that
`callosum.remote_pairing_batch_open` wouldn't offer now: `older_version` if its
version can't take a phone or app from another computer, and `too_many` if it comes
after the 16 computers that one question can name. It's absent otherwise. A batch
also leaves out every computer whose `tunnel` isn't `established`; those have no
member. So an app can name the computers that are left out before it opens a batch,
because the question names only those that take part. A sample is in
[`devices-batch-left-out-v1`](../test-vectors/devices-batch-left-out-v1/README.md).

`lets_us_add` is on a paired computer's row when its latest ordinary session
said which devices this computer may add there. It lists `app`, `computer`, and
`phone` in that order, keeping only the classes the other computer named. `[]`
means none, and an absent member means unknown. The last known list stays while
the computer is away, but not after a process restart, the pairing ending or
being made anew, or a new ordinary session that omits the announcement. Use it
for display, not as permission to pair; the other computer still checks that
when asked. See the [samples](../test-vectors/devices-lets-us-add-v1/README.md).

`our_app` is on a paired computer's row when it has answered an offer of this
computer's Alfonso approval key. `state` is `kept` if the other computer kept
the key, `refused` if it did not take it, or `none` if it acknowledged that
there was no key to offer. `kept` and `refused` include
`approval_key_fingerprint`, the same 64 lowercase hex characters as in
`callosum.local_approval_key_status` for the key that was offered. `none` has
no fingerprint. A refusal of an offer without a key leaves `our_app` absent.
It is also absent while an answer is still due or when there is no known
answer, including before the first exchange or with an older computer. The
last known answer stays while the other computer is away, but not after the
local callosum process restarts or when the pairing ends or is made anew. A new
session clears the answer when it sends its first offer. Use `our_app` for
display only: after a key changes, an extra answer for the old key can briefly
be shown for the new one until the other computer answers the new offer.

When `/remote_tools/enabled` is off, calls to tools on paired computers are
refused locally with `fed_remote_tools_off` and the message "Tools on other
computers are off on this computer." Nothing is sent to the paired computer,
so the caller can retry once the setting is back on. Management calls are not
affected.

`release_build` is `true` only while the device's current session has proved a
release build: its first frame after `hello` was a `session_assertion` (fed-wire
§3.6.1) that verified against the key recorded for a `phone` row at pairing. For
App Attest, the advanced assertion counter was stored durably before the session
was marked. A session of an Android phone whose proof was withdrawn reads
`false`. It is `false` for every other device and session: no
recorded key, a class other than `phone`, no assertion or one that was not the
first frame, a failed check or replayed counter, and before the first session.
A new session starts `false`, and the mark ends with the session that earned
it; it is never persisted and never changes `device_class`.

`pairing_release_build: true` is separate pairing-time evidence: this phone's
roster records an accepted App Attest or Android proof from QR or remote
pairing. The field is omitted without that proof. It does not assert anything
about the current session or take the place of `release_build`.

`proof` is there only for a phone that sent an Android proof in its current
pairing: `{"state","reason"}` with the states and reasons of
`callosum.own_proof_read`. It says why such a phone can't approve. Rows of
iPhones, simulators, apps and computers never have it, and a phone without a
proof neither. `callosum.devices_watch` sends a notice when it changes.
[`android-proof-v1`](../test-vectors/android-proof-v1) has a row for each state.

`app_version` is the version that a phone, simulator or app named last when it
connected (fed-wire §6): `{"version","build","seen_ms"}`. Show it to a person as
`1.1 (553)`. It is only what the app says about itself, so never decide anything
by it.

- `version` and `build` are strings of 1 to 32 characters from
  `A-Z a-z 0-9 . _ + -`.
- `seen_ms` is a Unix time in milliseconds: when the device last connected with
  this version. It can be up to an hour too old, because Callosum doesn't store
  the same version again within an hour. For the time of the last contact there
  is `last_seen_unix_ms`.
- The member is absent when nothing is known: for a computer, and for a device
  that hasn't named a version since it was paired. It is never `null`.
- It outlives a restart. An app that stops naming its version keeps the last
  one.
- Callosum forgets it when the device is unpaired, paired again, removed from
  the account or no longer trusted here, and when a trust backup is restored.
  The device names it again the next time it connects.

[`app-version-v1`](../test-vectors/app-version-v1/README.md) has a row with it and
one without.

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

`self.local_network` is `"refused"` while macOS refuses `ck-callosum` the local
network (System Settings, Privacy & Security, Local Network). This computer
then can't announce itself, use the router or connect directly to another
computer; incoming connections still work, so health stays as it is. The
member is optional and never has another value:

- It appears once every send to the local network has failed with "No route to
  host" (`EHOSTUNREACH`) for at least one minute without a break. Sends fail in
  the same way while macOS's own question is still on the screen.
- It disappears with the first send that works. That is about 30 seconds after
  the person allows it at most, or a little longer if a router search runs just
  then.
- It is absent in every other case: allowed, not tried, no private address on
  Wi-Fi or Ethernet, or a send that failed in another way. Absent therefore
  means "nothing to show", not "allowed".
- It is always absent on Windows and Linux, which have no such state that
  Callosum could read today.

`self.local_network_name` stands beside it when Callosum runs in a macOS app: the
name under which the person finds it in that list of the settings, such as
`"Connected Devices"`. It never comes without `self.local_network`. Without it,
Callosum is a plain program and stands there as `ck-callosum`.

Callosum finds out by sending an empty DNS query header (12 zero bytes) to
`224.0.0.251:5353`, every 30 seconds while the answer is unknown or refused and
every ten minutes after a send that worked. It sends this only while the mDNS
announcement or router port mapping is running, so the check itself never makes
macOS ask. Reading the inventory sends nothing. See the
[samples](../test-vectors/devices-local-network-v1/README.md).

`self.identity_in_use_elsewhere` is `true` while another computer uses this
computer's identity, for example because the home folder was copied to a new
computer. The account service keeps one connection for each key and closes the
older one with `4002`. The member appears when that has happened to this computer
twice within an hour, and disappears an hour after the last time. It's absent
otherwise and never `false`. Once isn't enough, because this can be the computer's
own connection from before the network was lost. `self.rendezvous` still says
how the connection is now: it comes and goes while both computers run. Only one of
the two may run CortexKit. A sample is in
[`devices-identity-in-use-v1`](../test-vectors/devices-identity-in-use-v1/README.md).

`self.expose_profiles` is ordered by profile name and reflects the latest profile
successfully accepted by the live exposure applier, not just the boot-time
profile or an edit that has not yet been applied. `operation_count` is the number
of entries in that profile's `expose` list; `peers_using` counts configured peers
whose `expose_profile` names it.

### Named sharing switches: `callosum.sharing_set` and `peer-sharing/v1`

Pairing or re-pairing a computer turns on the automatic shares `claustrum/vault`,
`ckbus/hub`, `entorhinal/hub-move`, `prefrontal/alfonso-coordination`,
`astrocyte/spending-figures` and `engram/backup-join` in the same store
transaction as its verified roster grant. Pairing already carries the
operator's approval, so these defaults need no separate confirmation. Phone,
simulator, desktop-app and unknown-class pairing do not enable them, nor does a
later class edit. No other sharing switch is enabled by pairing. The operator,
through the `ck` command or the desktop app (the daemon's direct caller), can
also enable a module-owned switch without editing any settings file:

```json
{"method":"callosum.sharing_set","params":{"fingerprint":"<peer fingerprint>","module":"claustrum","share":"vault","enabled":true}}
```

The `fingerprint` parameter requires the exact 32-hex fingerprint, not a name or
prefix. This local-only mutate operation replies `{}`. By default, enabling,
including re-approval, uses the daemon's `operator.confirm` with kind `enrollment`, the prompt a daemon
never skips, with the summary
`Allow "<peer name>" (<32-hex fingerprint>) on this computer: <label> (<n> operations)?`.
Modules write labels as a plain action the paired computer may take, such as
`Join this message hub`, so the label reads after the colon. The name and label
pass through `display_safe`. On a platform where the daemon reports
that it has no operator prompt (`operator_presence_unavailable` with reason
`unsupported_platform`), the direct caller's own request counts as the operator
act, as for computer pairing; any other unavailability refuses. Refusal changes
nothing and returns
`fed_operator_confirmation_refused`; backoff returns
`fed_operator_confirmation_backoff`. Both carry `detail.reason` as in [Why a
confirmation is missing](#why-a-confirmation-is-missing). At the Locked safety level the daemon refuses without
prompting (`operator_presence_unavailable` with reason `app_only`); that
refusal is `fed_operator_app_only`:
`This computer's safety level allows this change only from the Alfonso app.`
Disabling needs no prompt. An unknown peer returns
`fed_not_paired`; an unknown switch or incompatible current roster class returns
`fed_bad_request`. Disabling needs no running module: it is accepted for any
switch still shown while its module restarts, and for any switch saved for that
device, even if its module is gone. A declaration or pairing that changes
during the prompt must be selected and approved again. The switch write checks
the durable pairing in its transaction, so a CLI re-pair refuses the old
confirmation even before the daemon refreshes its roster. Non-Direct callers receive `fed_not_authorized`.
Federation always refuses the operation, even if a profile or switch names it.
With `/devices/confirm_sharing_on` set to `false`, enabling skips only the
confirmation; pairing and declaration checks, audit, and the `needs_review`
hold for added operations are unchanged. Enabling is also subject to the
[local access change setting](#local-access-change-setting); disabling is not.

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
`label` is nonempty operator-facing text. `description` is optional operator-facing
text. `operations` is a set of management
operation names owned by that same catalog entry, not module-qualified paths,
tools or another module's operations. Unknown operations are ignored.
`peer_classes` is a nonempty set drawn from `computer`, `phone` and `sim`. Unknown fields,
wrong types, invalid ids, duplicate share ids or invalid classes invalidate the
whole declaration, granting nothing. Only a nonce-verified entry for the owning
module is accepted; re-export entries and ambiguous duplicate module entries
cannot define switches.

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
The fixed automatic set for `prefrontal/alfonso-coordination` is the read-only
`fleet.board_item`, `fleet.waits_on` and `fleet.workspace_read`. They let the
Fonsos (long-lived agents) that prefrontal runs on a paired computer read board
items, waits and workspace information here, to coordinate work without changing
it.
See [fleet-share relay samples](../test-vectors/fleet-share-relay-v2/README.md)
for the caller stamp, relayed bodies, refusals and catalog filtering.
The fixed automatic set for `astrocyte/spending-figures` is just the read-only
`spend.share.read`. It lets Spending Tracker Analytics include figures from
other paired computers.
The fixed automatic set for `engram/backup-join` is the change
`engram.join_request` and the read-only `engram.join_status`. They let a paired
computer ask to join this computer's backup and check its request status.
The switches appear with their modules' `peer-sharing/v1` labels. An undeclared
switch is not listed. The `prefrontal/alfonso-coordination`,
`astrocyte/spending-figures` and `engram/backup-join` approvals stay dormant
without an error until their modules publish the declarations.
Operations in the fixed set become effective when declared and stop when removed;
undeclared operations are neither advertised nor callable through these shares.

An enabled fixed share approves its current fixed set, including a newly added
fixed operation such as `ckbus.hub_status`, without separate review. Other added
operations are held with `needs_review` until the operator confirms re-approval
through `callosum.sharing_set`. Such confirmation adds the live operation set to
the fixed approval. Migration 71 enables `ckbus/hub` once for already-paired
verified computers; migrations 77, 95, 98 and 101 do the same for `entorhinal/hub-move`,
`prefrontal/alfonso-coordination`, `astrocyte/spending-figures` and
`engram/backup-join`, respectively.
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

### Device access for paired phones and apps

A local module may declare its own app-facing operations in its SUBC manifest:

```json
{"provider_declarations":{"callosum":{"version":1,"phone_operations":[
  {"surface":"tool","name":"search","audience":["phone","app"]}
]}}}
```

Only version 1 is understood. `surface` is `management` or `tool`, and `name`
must name a live operation on that surface of the declaring module. `phone`
applies only to a currently paired phone session that proved a release build;
`app` applies to paired apps. `simulator` and unknown audiences do not grant
any access. Services Callosum consumes, such as the vault, cannot use these
declarations to offer operations. Management operations on the never-federate
list cannot be declared either. Callosum
uses the daemon's effective declaration set, not the module's requested set or
its `first_party` marker. The daemon uses requested declarations for a verified
spawn that declares it does not host third-party code; otherwise it uses the
approved set. Duplicate entries combine their audiences.

A reviewed list built into Callosum supplies declarations for modules that
cannot declare these operations themselves, because they run third-party
programs:

| Module | Operation | Kind | What it does |
| --- | --- | --- | --- |
| `mcp-stdio-adapter` | `connectors.list` | query | lists local MCP servers without their commands, environment or secrets |
| `mcp-stdio-adapter` | `connectors.watch` | watch | notifies the phone of changes |
| `thalamus-harness` | `harness.status` | query | lists the third-party harnesses that are installed |
| `thalamus-harness` | `harness.install` | mutate | installs a version that CortexKit has tested and signed; the module asks for the person's confirmation |

Paired phones must prove a release build on the current session. A separately
paired Alfonso Desktop app can only call `harness.status` from this list, not
install or remove a program. For both, the daemon must have verified the spawn
for that exact module and its catalog must list the operations
with the expected kinds and delivery. Each has a per-device off switch and uses
the daemon's declaration digest for the same dispatch checks as a module's own
declarations.

Separately, Connected Devices supplies the management
operations on its fixed `PHONE_VAULT_OPERATIONS` list for the vault (`claustrum`).
An app or a phone whose current session proved a release build gets them from
this source, on by default when the live vault catalog lists them. They have
individual off switches under the vault module. They use the
existing vault route and its checks, not a module-declaration digest; they do
not allow the vault to offer its own declarations. A remote-paired device's
vault hold applies to this source too (see `callosum.vault_hold_clear` below).

A phone's share sheet opens its own short connection (fed-wire §8.10), and an
iOS share extension can't prove the genuine app there. So a share connection
gets only the operations on the fixed `PHONE_SHARE_OPERATIONS` list, and only
those that the running module declares for `phone`: `upload.begin`,
`upload.chunk`, `upload.finish`, `upload.abort`, `upload.place` and
`session.enqueue_user_message` of `occipital`, and `rooms.post` of
`prefrontal`. The proof that counts there is the accepted one that came with
the phone's current pairing. The switches below apply to share connections too,
and an entry in the permission group's `share_operations` keeps working as
before, without a proof or a declaration.

The device's profile and eligible declarations are the ceiling for access.
Saved switches can narrow either source. A module-declaration-only request must reach the same spawn,
incarnation and effective declaration digest that granted it. A mismatch fails
as retryable, never sent, and triggers a catalog reread. A route served by a
child process that a module starts under its own id prefix carries no such
digest, so a declaration admits nothing on it. Changes take effect through the live permission update without
disconnecting the phone. A module-declaration-only request, whether a tool, a watch, or
a plain or framed management call, is sent once on the route whose target was
checked; it is never reopened or resent on another route. A management reply
keeps its binary flag exactly as on a profile-granted call. A declaration-only
mutation is ledgered like any other: if the route fails after the request was
sent, its outcome is unknown, never "not sent".
While a module restarts, operations granted only by its declarations are
unavailable until it is running again.

#### Managing device access on the computer

Only clients connected directly to the local daemon, such as the desktop app
and `ck`, can use these operations. The daemon identifies the caller from the
connection, not the request body. These operations never federate. Computers
continue to use named sharing switches.

- `callosum.device_access_read {fingerprint}` returns `{fingerprint, name,
  class, profile, customized, revision, modules}`.
- `callosum.device_access_watch {fingerprint}` sends the read body as its first
  notice, then a full body whenever it changes.
- `callosum.device_access_preview {fingerprint, revision, changes}` returns
  `{also_on, also_off, refused, asks}` without writing anything. `asks` is true
  if this change would ask you to verify it's you.
- `callosum.device_access_save {fingerprint, revision, request_id, changes}`
  returns `{access: <read body>, refused}`.
- `callosum.device_access_reset {fingerprint, revision, request_id}` returns
  `{access: <read body>, refused: []}`.

Modules have `{module, display_name, state, view_only, groups, operations}`.
A group has `{id, title, description?, state, operations}`. Ungrouped
operations sit directly under the module. Each operation has `{surface, name,
title?, description?, kind, source, state, reason?, requires}`. `kind` is `read`
or `change`; `source` is `profile`, `declared` or `both`. An unavailable row has
one of these reasons: `requires_unavailable`, `release_build_required`, or
`module_not_running`. A module that is not running has null operation title,
description and kind. Stale entries for missing operations in running modules
are omitted. An operation's title and description come from the module's
declaration for paired devices if it has them there (at most 60 and 120
characters, without control characters); otherwise the title comes from the
manifest's `operation_titles` and the description from the catalog. Tools can
have a title only in the declaration. Module and group state is `on`, `off` or
`mixed`, ignoring unavailable operations.

A phone doesn't have to be connected for this. It counts as proven if its live
session proved a release build, or if the proof that came with its current
pairing is stored and accepted. So `release_build_required` means that this
pairing never proved the genuine app, or that the proof was withdrawn. A live
session on a withdrawn Android proof offers no declared operations. If the
stored proof can't be read, the answer is `fed_target_unavailable`. This rule is
only for these five operations: what a phone may call follows its session's
own proof. The watch sends a new body when a proof is recorded or withdrawn.

Each change specifies `{module}`, `{module, group}`, `{module, view_only: true}`
or `{module, surface, name}`, plus `enabled`. Off withdraws profile grants as
well as declared grants, including for profile operations allowed on share
connections. Enabling an operation also enables its requirements;
disabling an operation disables its dependents. Operations in a dependency
cycle move together. An operation that requires something outside the device's
universe or unavailable cannot be enabled. A new requirement that is off does
not turn on automatically; its dependent turns off. View-only disables changes
in the module, not reads; turning view-only off enables changes under the same
dependency rules. `view_only` is true in a read body when at least one read is
on and every available change is off.

What a person has switched off, by itself or with its group, is never switched on
by a change of a module's groups. An update of a module can move an operation to
another group, take it out of all groups, or give the group another id. The
operation then stays off, also in a group that is on, until somebody switches it
on, or a group while it is in it. In the same way an operation that was switched on
with its group stays on, unless it's moved into a group that was switched off after
that. A new operation follows the group that it arrives in. Two
choices aren't about single operations and follow what a module has at the
moment: `{module}` and view-only. So an operation that is off only because its
whole module was switched off comes on when it is moved to a group that was
switched on after that. For a group that an earlier version of Connected Devices
switched, all this counts from the first time that the module is in the
catalog after the update.

`requires`, `also_on`, `also_off` and `refused[].target` reference operations as
`{module, surface, name}`. An unresolved requirement has `surface: null`.
`refused` entries also have a `reason`. Save applies accepted changes and
returns the refused ones; an entirely refused save does not advance revision.
Save and reset ask you to verify it's you before widening access, including
when a saved change can restore access to actions that aren't available now.
A change that only takes access away doesn't ask. A mixed change asks once
and names the actions it turns on, including their requirements. A reset asks
whether to restore everything that was switched off. The
[local access change setting](#local-access-change-setting) is checked first for
a widening request. After a successful write, reusing a request ID returns the
first response unchanged without another question, even with a stale revision.
Replay records are kept for 24 hours, at most 64 per device.

A stale revision on preview or a non-replayed write returns `fed_conflict`
with the message `this device's access changed; read it again`. The write also
returns that error without making changes if a new catalog would turn on an
action the question didn't cover. Use a watched revision or read again; the
error has no revision field. A decline, missing confirmation surface, or
expired question uses [the same refusal as other trust edits](#why-a-confirmation-is-missing),
without a typed-confirmation token. See the
[confirmation examples](../test-vectors/device-access-v1.6/README.md).

Catalog, profile, pairing and choice changes wake the watch; intermediate
updates can coalesce. Unpair and re-pair clear choices and replay, but an old
revision cannot be used for a new pairing. If another computer pairs a device again
that is still paired here, only the replay is cleared: the choices stay, under the new
pairing. Restoring paired device records
from a trust export preserves choices, advances the revision, and does not
restore request IDs. Non-direct callers
get `fed_not_authorized`; missing pairs get `fed_not_paired` and invalid
params get `fed_bad_request`.

#### A phone's declared-operation switches on a paired computer

Each paired computer serves these operations itself, without an expose-profile
entry. The target is the calling device from the authenticated peer session,
never a fingerprint supplied by the caller.

- `callosum.own_declared_operations_read {}` is a query returning
  `{"modules":[...]}`. The module rows have the same shape as
  `device_access_read`; the phone does not receive the desktop read's envelope.
- `callosum.own_declared_operations_watch {}` is a query with watch delivery.
  Send `subscribe` with empty object params, not `call`. The first notice is
  the read body; subsequent notices send the full body only when it changes.
  Catalog, live exposure and switch changes wake the watch without polling;
  intermediate changes may coalesce.

Only a phone whose current session has a verified release-build proof gets
rows. Unproven phones and simulators can read and watch `{"modules":[]}`.
Computers and apps cannot use either operation. The federated catalog
advertises them only to release-proven phones, and lists the watch only on a
session that negotiated subscriptions. A caller outside the operation's
policy gets `fed_not_exposed`. For an admitted caller, a `fingerprint` or
other extra param gets `fed_bad_request`.

See [`device-access-v1`](../test-vectors/device-access-v1) for generated
desktop and phone replies, watch notices and refusals.

#### Restore status and to-do tasks

These operations are declared for phones that prove their current session runs
the genuine release app and for paired Alfonso apps. They can be switched off
on the computer. Direct callers on the computer can also use them. Paired
computers, simulators, unproven phones and share connections don't get them.

- `callosum.restore_read {}` is a query. It returns the CortexKit service's
  `restore.status` reply without `op`: `{run?, recent, todo?}`. If there has
  never been a restore, it returns `{"recent":[]}`.
- `callosum.restore_watch {}` is a query with watch delivery. Use `subscribe`,
  not `call`. The service sends the first snapshot immediately and later sends
  whole snapshots at most once a second. Each notice is the service's `status`
  object, with no added envelope. Each open watch has one service subscription
  and ends when that subscription ends. The app can then subscribe again.
- `callosum.restore_todo_set {id, done}` ticks (`done: true`) or unticks
  (`done: false`) the row with that string ID and returns `{}`. It does not
  ask you to verify it's you. These operations cannot start, stop, continue,
  undo or dismiss a restore.

The status belongs to the service, which defines it in
[`restore-run/v1`](https://github.com/cortexkit/subconscious/blob/master/docs/control-plane.md#restore-runs).
Skip unknown members and don't interpret words you don't recognize. Connected
Devices does not filter or cache the snapshots. A service refusal retains its
`code`, `message` and optional `detail`. On the paired connection, `fed_` codes
come from federation: a service refusal with a reserved code is wrapped as
`executor_error`.
If the service is unreachable or too old to know the operation, the answer is
`not_ready`. Invalid params return `bad_request`, and an unauthorized caller
at the module gets `not_authorized`. See the
[samples](../test-vectors/restore-status-v1/README.md).

#### How a computer is doing: `callosum.computer_read`, `computer_watch` and `computer_notes`

An app reads over its own connection to a computer what the CortexKit service there says
about it: CortexKit's version, its parts with their state and health, memory and processor
use, and the updates that wait. The same callers as for the restore status get these three
queries, by declaration. They can be switched off on the computer.

- `callosum.computer_read {}` returns `{"computer": {…}}`. The object is the service's
  `computer.read` reply without `op`, otherwise unchanged. Its form is `ck.computer/v1`,
  which the service defines. Skip members that you don't know.
- `callosum.computer_watch {}` has watch delivery. Use `subscribe`, not `call`. Each notice
  has the form of the reply, complete, and the first one comes at once. Each open watch has
  one service subscription and ends with it, also when it can't keep up. Then subscribe
  again. Keep a watch open only while somebody looks at the page.
- `callosum.computer_notes {part}` returns `{"notes": {…}}`, the service's `computer.notes`
  reply for the part with that module id: what is new in the update that waits for it. The
  other two leave these notes out because of their size. A phone asks when the person opens
  the row of that part.

Connected Devices may add members beside `computer` and `notes`.

| Code | Meaning |
| --- | --- |
| `not_ready` | The service there doesn't answer at the moment. Ask again. |
| `service_too_old` | CortexKit there is from before this read. It has to be updated on that computer once. |
| `bad_request` | The params don't have the form above. |
| `not_authorized` | The caller may not ask. |

The service's own refusals keep their `code`, `message` and optional `detail`. On the paired
connection a service refusal whose code begins with `fed_` is wrapped as `executor_error`.

If an operation is missing in the computer's catalog, look at the words in `provides` of the
entry `callosum` (fed-wire §7.1). With `computer-read/v1`, somebody switched the operation
off there for this device. Without the word, Connected Devices there is older than 0.1.22.

#### Starting an update on this computer

A release-proven paired phone or paired Alfonso app uses its own connection to the computer
that is to update. These three `mutate` operations are offered by declaration. A paired
computer or a direct caller cannot use them; to start there, use `ck upgrade` on that computer.

- `callosum.computer_update_accept {plan_digest, approval: {statement, signature}}` calls
  `updates.accept` and returns `{accepted: true, plan_digest, good_until_ms}`. The CortexKit
  service checks the signed statement and keeps the approval. Repeating the same statement
  returns the same answer.
- `callosum.computer_update_start {plan_digest}` calls `updates.start` and returns
  `{run_id, plan_digest}` when the update writes its first run record. Allow 60 seconds for
  the service to answer. Repeating the call for the same approved start returns the same run;
  use a new call if the answer was lost.
- `callosum.computer_update_withdraw {plan_digest, issued_at_ms?}` calls `updates.withdraw` and
  returns `{withdrawn: true}`, or `false` if there was nothing to withdraw; either way,
  nothing is kept afterwards. It does not stop a run. `issued_at_ms` is the signed time of the
  approval, the same text as in the statement. Send it: then the service also refuses that
  approval if it arrives after its withdrawal.

`plan_digest` is 64 lowercase hex characters. `statement` and `signature` are nonempty
unpadded base64url strings, at most 32 KiB and 512 bytes as encoded, respectively. Unknown
params, including `device` and `pairing_id`, are refused. Connected Devices takes the device
fingerprint from the connection and reads its current pairing before each call. It supplies the
pairing id to `updates.accept` and `updates.start`; `updates.withdraw` takes only the device
and plan. Only the service interprets and verifies the statement.

| Code | Meaning |
| --- | --- |
| `not_ready` | There is no current pairing, or the service there doesn't answer at the moment. |
| `service_too_old` | CortexKit there doesn't know this operation. Update it on that computer once. |
| `bad_request` | The params don't have the form above. |
| `not_authorized` | The caller may not ask. |
| `approver_waiting` | The signature is valid, but this device still needs permission. The service is asking on the computer to be updated. Retry `updates.accept` with the same signed bytes after a yes. |

Replies omit the service's `op`. Its refusals keep their `code` and optional `detail`, such as
`detail.run_id` for `update_running`. They also keep the service's message, except that
Connected Devices explains `approver_waiting` in plain language. An operation can be switched off on
the computer for each device. Access is checked on every call, so switching off start still
refuses it after a successful accept. If the `callosum` catalog entry has `computer-update/v1`
in `provides` but an operation is missing, it was switched off for this device.

#### A phone's own proof of the genuine app: `callosum.own_proof_read`

`callosum.own_proof_read {}` is a query that every paired phone may call, also
one without a proof. It is always in a phone's catalog. It answers about the
calling phone only and needs no exposure entry:

```json
{"state":"refused","reason":"unlocked","session_proven":false}
```

`session_proven` speaks of the session that asks: `true` if the phone proved in
it that it runs the genuine app, which every approval needs. The other members
speak of what the computer has recorded, so `accepted` with `false` is possible:
the key counts, but this session began without a valid signature. A new session
puts that right. The answer is final for the session, because the computer judges
the signature before the phone's first question. An older Callosum doesn't send
the member; then the phone doesn't know.

| `state` | `reason` | Meaning |
|---|---|---|
| `accepted` | absent | The phone may approve. An iPhone with a recorded App Attest key reads this, too. |
| `waiting` | `list_too_old` | The proof is right, but the computer has no copy of Google's list of withdrawn keys, or one older than 7 days. It decides by itself as soon as it has the list. |
| `refused` | `unlocked` | The bootloader is unlocked, or the system isn't verified. |
| `refused` | `not_hardware` | The key isn't in secure hardware that Google vouches for. |
| `refused` | `revoked` | A certificate of the chain was on Google's list at the pairing. |
| `refused` | `other_app` | The key belongs to an app that isn't ours. |
| `refused` | `invalid` | Another check failed. |
| `refused` | `list_too_old` | The proof waited more than 30 days and this run couldn't load a usable list. Before refusing, the computer tries loading the list again after a restart. |
| `withdrawn` | `revoked` | Accepted once, and on the list later. The phone can't approve or use the actions that modules declare for phones. |
| `none` | absent | This computer has no proof of the phone. |

The way back from `refused` and `withdrawn` is an attest-only window
(`ck callosum pair --qr --attest <fingerprint>`) or a new pairing. When the state
changes, the computer ends the phone's session like at a key rotation, so a phone
that reads once in each session is never behind. Readers accept further members
and take an unknown `state` for one that allows nothing.

Simulators, desktop apps and computers get `fed_not_exposed`. A param of any
name gets `fed_bad_request`, and an unreadable store `fed_target_unavailable`.
[`android-proof-v1.2`](../test-vectors/android-proof-v1.2) has every answer.

`vault_held` is `true` while this computer keeps the phone away from its vault: the
phone was added on another computer, and nobody has allowed the vault here yet
(`callosum.vault_hold_clear`). The catalog lists none of the vault's operations
then, which alone could also mean a vault that is switched off. The member is absent
otherwise, and an older Callosum never sends it. When somebody allows it, the
operations appear in the session's catalog, and the phone reads again.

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
`pairing`, `app_version`, `batch_left_out`, `lets_us_add`, `our_app` or `hub_conflict`, or the
top-level `hub`, `unpaired_hub` or `self`, has changed since the last notice.
When a conflict ends, the next snapshot omits
its `hub_conflict` member. When macOS's refusal of the local network appears or
ends, the next snapshot adds or omits `self.local_network` and its
`self.local_network_name`, and in the same way `self.identity_in_use_elsewhere`
and `self.own_app`. Changes to only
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

### Profile health in `health.check`

The `ck` terminal also reads the `profile` object of callosum's `health.check`
metrics payload. It says whether the running daemon has applied the paired-device
configuration in its store, and is `null` until that configuration loads:

```json
{"status":"deferred","error":"device sharing changes not yet applied: phone"}
```

`status` is one of:

- `current`: the stored device policy matches what the module is serving.
- `unreadable`: the device policy could not be read or validated.
- `deferred`: the saved device policy could not yet be applied in full. Changes
  wake the runtime after daemon commits; a 10-second backstop also notices separate
  CLI commits. A deferred or unreadable policy is tried again every 10 seconds, also
  when nothing else changes. The permissions of the devices that stay paired are
  applied first: a device that was unpaired and is still busy doesn't hold them up.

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

This field does not change the `rendezvous` status values or their severity rules.
The diagnostic can appear while the status is still `unreachable`, before a
repeated local failure reaches `refused`. Missing/legacy credentials and readable
JSON with a missing or non-string token allow the daemon to run for repair through
`ck account login --pair`, after a damaged file was moved aside; readable public pins and revocations are imported first.

The diagnostic clears when the next local authentication snapshot and identity
checks succeed, or when rendezvous is connected, disabled or waiting for device
approval. `null` does not prove the cloud connection is up. Detailed errors stay
in local diagnostics; desktop and terminal readers should display this reason
without using it as an authorization decision. Older builds omit the field.

### Signed-out health in `health.check`

`rendezvous` and `account` name why a computer is signed out of an account that it
had joined. Health stays `ok`, and the summary is one of these sentences:

| `rendezvous` and `account` | Summary |
| --- | --- |
| `account_deleted` | Signed out: this computer's CortexKit account was deleted. |
| `device_removed` | This computer was removed from your account. To add it again, run ck account login --pair. |

The state survives a restart and ends with the next sign-in. A computer that never
joined an account reports `not_enrolled`, without a summary. While this computer
has a current replacement row in `replaced` state (see [Whether this computer was
replaced](#whether-this-computer-was-replaced)), the replacement sentence there
takes the place of the `device_removed` one.

### Identity health in `health.check`

The nullable `identity_error` metric carries only four fixed safe strings:

- `identity_unavailable`: startup is waiting for the vault. Registration and
  health are available, but callosum serves no federation or local management
  operations until its identity loads. Health is Degraded during this wait.
- `vault_upgrade_required`: claustrum answered module-secret calls with
  `unknown_method`, meaning that vault version doesn't support module secrets.
  Health is Failing and no federation or management operations are available.
  Update Credential Vault and restart Connected Devices.
- `identity_missing`: other devices know this computer by an identity that the vault
  doesn't have any more, for example because the vault was emptied. Health is Failing.
- `identity_of_another_computer`: the vault has an identity, but not this computer's.
  Either of its two keys can differ. Health is Failing.

In the last two states callosum stays registered and waits. It looks again every
five seconds and goes on by itself once the vault has this computer's identity
again. A reader that doesn't know the two strings can treat them as any other
value that isn't `null`.

The metric is `null` after vault-backed identity startup succeeds. It never
contains a path, key, token, vault error text or version taken from a response.
Consumers must not use it for authorization; older builds omit it. Missing items
are not evidence that the vault is old: a successful module-secret list is
required before any put, and ordinary startup never replaces a recorded public
identity with no corresponding vault identity.

### Start as a new computer: `callosum.start_anew`

This local mutation takes `{}` and accepts only a Direct caller. It is never
federated. It can run only while startup is waiting with `identity_missing` or
`identity_of_another_computer`; otherwise it returns `fed_start_anew_not_needed`.
In that waiting state only this operation is served on the management surface.
Other operations return `fed_not_ready`.

If the vault has no identity item, Connected Devices asks on the caller's route
for `callosum.start_anew` using `start_as_new_computer` with no values. With
CortexKit 0.25.69 or later, if `HELLO_ACK.subc_capabilities` advertises
`approver-list-start-anew/v1`, the question includes `approver_list: "start_anew"`
so one yes also covers starting the service's approval list over. No other question
includes that member. Leaving while that question is open cancels the request.
After a yes, it verifies that the vault still has no identity item before writing
the marker; the vault must list its items successfully before and after the
question. This path does not
require `module-secret-set-aside/v1`. If the item is present and does not match
the store's identity (or cannot be decoded), the vault must provide that
capability, verifies the person itself, and checks the item's version. The vault
approval continues if the caller leaves. A refusal leaves the store in place.
On success the reply is `{"state":"starting_anew","kept_in":"<folder>"}`, with
the full path of the folder that will hold the old files. If
the service does not schedule an automatic restart, the reply also has
`"restart_needed":true`; run `ck module restart callosum`. The restart saves
the old files before opening the new store. If the correct identity comes
back before the saved files are committed, the restart puts the old files back.
At each start with no hub choice, Connected Devices reads the store in the newest kept
folder. If that store made its own computer the hub, this computer becomes its own hub
again, without a question and under the same checks as when a computer first becomes
its own hub.
After an automatic restart, the command waits for the module to come back and
for the service to answer its first `approver.take_over`, which checks whether
the approval list belongs to the new identity. The command then calls the service's
local owner operation `approver.start_anew`. This can ask separately when the
vault asked the first question and the approval list still belongs to the old
identity. A refusal or no answer doesn't undo the new identity. A service that
doesn't know the operation is left alone. Every `callosum.start_anew` answer is
recorded in
[`start-anew-v2`](../test-vectors/start-anew-v2/README.md).

| Error | When |
| --- | --- |
| `fed_not_authorized` | Any caller other than the direct one. |
| `fed_bad_request` | `params` isn't `{}`. |
| `fed_start_anew_not_needed` | This computer still has its identity, or it's back. |
| `fed_start_anew_busy` | Another call is still running, for example while the person is asked. |
| `fed_start_anew_vault_upgrade_required` | The item is present but the vault doesn't have the capability. |
| `fed_start_anew_vault_unavailable` | The vault didn't answer, or it couldn't read the item now. |
| `fed_start_anew_save_failed` | Connected Devices couldn't write what it needs for the restart. The vault may have put the old item aside already; calling again is safe. |
| `module_secret_version_conflict` | The identity item changed or another identity appeared while the person was asked. |
| `module_secret_limit`, `module_secret_protected` | The vault couldn't put the item aside. |
| `approval_declined`, `approval_unavailable` | The person declined (including a recent decline), or the question couldn't be asked or answered. |
| `fed_operator_app_only` | The safety level allows this change only from the Alfonso app. |

If the vault could not ask about setting aside a present item,
`approval_unavailable` carries `detail: {"expected_version": <n>}`. This is the
version the vault was asked to set aside, not an approval. A terminal caller can
ask the vault directly with `ck auth module-secret set-aside --module callosum
--name identity --expected-version <n> --json` (Credential Vault 0.12.0 or later).
If that succeeds, the caller sends `callosum.start_anew` again; a missing item
still requires Connected Devices to ask its own question. Refusals of that
question do not carry `expected_version`.

## Local access change setting

`/devices/access_changes_from` defaults to `"computer"`: direct `ck` and
Alfonso app callers follow the confirmation rules for each operation. In
`"app_only"` mode, pairing on this computer (QR and computer pairing), setting
a device class, widening access, turning on a sharing switch, extending remote
pairing permission and lifting a vault hold must come from the Alfonso app,
in addition to the existing caller checks. The daemon proves that: it marks a
route with an `operator_app` stamp naming `alfonso-desktop` only when the
connection that opened it belongs to an app build the daemon trusts, checked
from the app's own signed identity. A request on any other route, `ck`
included, isn't from the app. Without the stamp, a local request for one of those changes returns
`fed_app_only`: `This computer's settings allow this change only from the Alfonso app.`
Narrowing changes, including unpairing, need no app stamp. Remote pairing and
one-step confirmation keep their existing prompt rules. Previously granted
remote pairing permissions still apply until withdrawn.

## Local roster and permission-group edits

These mutations require the daemon-stamped direct caller. They are never
federated, even if a permission group lists them.

- `callosum.roster_set_class`: pass `peer` (stored name or fingerprint) and
  `class` (`phone`, `sim`, `app` or `computer`). Returns `name`, `fingerprint`
  and `class`.
- `callosum.peer_set_profile`: pass `peer` (stored name) and `group` (existing
  group name). Returns `{changed, name, fingerprint, group}`. `changed` is
  false when the daemon's device already has that group; no write is made.
- `callosum.remote_pair_set_profile`: pass `class` (`phone` or `app`) and `group`
  (existing group name, or `null` to clear it). Returns `{changed, class, group}`.
- `callosum.expose_edit`: pass `add` (boolean), `group`, `module`, and one of
  `tool` or `operation`. Returns `devices: [{name, verified}]`. When adding to
  a group used for future remote pairings, it also returns `used_for_future_devices: true`.

Setting a class is NULL-only and asks `Set "<name>" as a phone?` (`a simulated phone`, `an app`, `a computer`). Moving a
device with a verified pairing to a group that adds operations asks `Give "<name>" access to
<n> more operations?` (or `1 more operation?`). Assigning a group for future remote pairings asks when
it adds operations compared with the previous group: `Give <n> more operations to phones that another computer adds, with the "<group>" group?`
(`1 more operation`, `desktop apps`). Exposure and sharing are counted separately.
Adding an entry to a group used by devices with verified pairings or selected for
future remote pairings asks `Give the "<group>" group 1 more operation: <module> <operation>? Used by <devices>.`
The prompt says `1 more share-sheet operation` for a share-sheet entry and shows
the tool instead of the operation for a tool entry. A verified pairing still counts for these
checks and for the app-only setting if the device is missing from the account's
list or temporarily suspended. Removing operations, clearing a group,
changing groups without adding access, and configuring a group for an unpaired
device do not ask. Approval uses `operator.confirm` with kind `enrollment`. Callosum rechecks
the change at commit; a refusal or a change to the approved snapshot leaves
the store unchanged. A missing confirmation is refused as in [Why a confirmation
is missing](#why-a-confirmation-is-missing). At the Locked safety level the daemon refuses without
prompting (`operator_presence_unavailable` with reason `app_only`); that
refusal is `fed_operator_app_only`:
`This computer's safety level allows this change only from the Alfonso app.`

### Typed operator confirmation when no system prompt exists

For the trust edits above and `pairing_qr_confirm`, omit `confirm` on the first
request. Only if the daemon reports `unsupported_platform`, callosum returns
`fed_operator_typed_confirmation_required` with `detail.summary` (the prompt
text) and `detail.confirm` (an opaque token). Show the summary and obtain the
person's typed approval before repeating the same request with that token in
`params.confirm`. It is single-use, expires after two minutes, and binds the
requested change and the store revision. An expired token or changed snapshot
returns `fed_operator_confirmation_stale`; discard the token and start over.
The second request still checks operator presence. A timeout, decline, or other
prompt error is not permission to use typed confirmation.

### Why a confirmation is missing

Every local operation that asks the person to verify it's them refuses the same
way when the confirmation is missing. The code is
`fed_operator_confirmation_refused`, or `fed_operator_confirmation_backoff` while
the daemon holds new questions back after a recent decline. `detail.reason` says
why. It is a closed list:

| `detail.reason` | Meaning |
|---|---|
| `declined` | The person declined, now or (with the backoff code) a moment ago. |
| `setup_required` | The CortexKit service can't ask yet: on Linux, `ck setup operator-prompt` hasn't been run for this user, or only by an older version whose rule allows an answer only at the computer's own screen. After it, the question comes up in a window at that screen, and over SSH in the terminal of the command that caused it. |
| `account_without_password` | The person's account on this computer has no password, which the check needs on Linux and Windows. Asking again can't succeed before they have set one: with `sudo passwd $USER` on Linux, in the system's settings on Windows. |
| `timed_out` | The question was shown, but nobody answered it in time. |
| `busy` | Another question is open or waiting on this computer. |
| `unavailable` | The question couldn't be asked. The cause isn't known, or it is none of the others. |
| `connection_lost` | The daemon gave no usable answer. |

With the backoff code, `detail.retry_after_ms` is the remaining wait if the
daemon supplied it; otherwise the member is absent. `message` is a sentence for
the person that ends with what stays true, such as "No change was made." Apps go
by `code` and `detail.reason`, never by `message`, and ignore members of `detail`
that they don't know. A call that was cancelled, or whose route closed, can have
the refused code without `detail`.

None of these reasons permits a typed confirmation. Only the daemon's
`unsupported_platform` does (above), and it is never reported as a refusal of
these operations. At the Locked safety level the code is `fed_operator_app_only`,
without `detail`.

## Local QR pairing: `callosum.pairing_qr_open`, `pairing_qr_watch`, `pairing_qr_confirm`, `pairing_qr_cancel`

The desktop app's Add a phone page, the `ck` terminal and `ck callosum pair --qr`
use these operations. All four require the daemon-stamped `Principal::Direct`;
module, unverified and absent principals receive `fed_not_authorized`. A JSON
`principal` is not authority. All four are never federated (`fed_not_exposed`),
even when explicitly exposed. Params are objects with exactly the fields below;
missing fields, wrong types and unknown fields receive `fed_bad_request`.

### Open (mutate)

Request and reply bodies on callosum's local management surface:

```json
{"method":"callosum.pairing_qr_open","params":{"class":"phone"}}
```

```json
{"window_id":42,"qr_payload":"<exact QR text>","expires_at_ms":1792500300000}
```

`class` is `phone|sim|app`. Omit `expose_profile` to pair without a permission
group. The device then gets only its eligible declared operations, subject to
its device-access switches; simulators have no eligible declarations. If given,
`expose_profile` must name an existing group, as with `ck callosum pair --qr
--group <group>` (also `--expose-profile`). The group adds to the declarations;
an unknown group returns `fed_bad_request` without replacing the current window.
A signed, account-bound device snapshot
is required, and at least one way for a phone to use the code: a LAN IPv4 address
that accepts connections, which then goes into the code, or a connection to the
account service, over which the phone opens a relay pipe (fed-wire §3.6). With only
the second, the code holds no address. With neither, the answer is
`fed_target_unavailable` with a message that names both, and no window opens. While
callosum still starts, the answer is `fed_not_ready`, so that a code doesn't leave
out an address that comes a moment later. The payload is the exact encoded string
the CLI renders, accepted by the existing QR decoder, not an image or a second
envelope. It contains a fresh pairing secret: render it locally, never log it.
`window_id` is a positive JSON integer, and `expires_at_ms` is Unix milliseconds.
Opening expires any existing open, claimed or pending window. Invalid options
do not replace the existing window. The QR expires after five minutes; a
claimed handshake has the existing two-minute confirmation deadline.

See [`pairing-qr-ops-v1`](../test-vectors/pairing-qr-ops-v1) for generated open
requests and outcomes with and without a group; [`pairing-qr-ops-v3`](../test-vectors/pairing-qr-ops-v3)
includes those cases plus generated `pairing_qr_cancel` requests and outcomes.

For `pair --qr --attest`, pass `attest` (the fingerprint of a verified paired
phone) instead of `class` and `expose_profile`. Only that phone can claim the
window. The confirmation records a verified release-build proof without
changing the phone's class or group.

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

SDK limitation: the handler cannot tell a subscription from a plain call.
`RequestCtx` exposes no request-kind distinction and no way to detect whether a
caller consumes events.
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
{"state":"claimed","device_name":"Phone","source_addr":"192.168.1.8","fingerprint":"0123456789abcdef0123456789abcdef"}
{"state":"claimed","device_name":"Phone","source_addr":"relay","fingerprint":"0123456789abcdef0123456789abcdef","already_paired":true}
{"state":"granted"}
```

`claimed` is emitted only once the store is pending confirmation, not during
the intermediate handshake claim. `fingerprint` is always the full 32-character
lowercase hex key fingerprint, never null. `device_name` is the account registry
name passed through `display_safe`, or JSON `null` when no name is available;
an empty name stays empty. For both `claimed` and `foreign_attempt`, `source_addr`
is an IP without a port (IPv6 has no socket brackets), or the word `relay` for a
device that came over the account's relay. `already_paired` is `true` if this
computer has a pairing with the device now, which the new one would replace, and
is absent otherwise, never `false`. It is also absent for an attest-only window,
which replaces nothing. Show it before the person types the words: what was chosen
for the device's access is forgotten, and it gets what this window gives. No fallback
device name or source address is invented. A pending claim missing a peer key
or valid source is a store inconsistency: callosum logs an ERROR and emits
`expired` instead of `claimed`, then ends the stream.
Each foreign source is reported at most once per subscription. The only terminal
notices are `granted`, `declined`, and `expired`; exactly one is emitted, then the
subscription ends with StreamEnd. A grant that is withdrawn before it takes
effect (the device is unpaired or retired while its admission is being
published) leaves the window `declined`, which is also what the phone is told.
A watch that already reported `granted` is not corrected: subscribe to the watch
again or read the device list. Readers must skip unknown `state` values.
A late subscriber receives the state currently observable in
the store, so rapid transitions between polls can be coalesced. Words, word
hashes and PSKs are never notice fields. While a watch request remains open,
callosum reads the window whenever this computer's daemon changes a QR window,
when the window's own lifetime or confirmation deadline ends, and otherwise
every 2 seconds, which finds changes made by another process such as a CLI
command. Unsubscribe, route loss or connection loss cancels the handler and
stops reading without a terminal notice or declining the window.

`test-vectors/pairing-qr-watch/events.json`, `test-vectors/pairing-qr-watch-v2/events.json`
with the two `relay` notices added, and `test-vectors/pairing-qr-watch-v4/events.json`
with one `already_paired` notice more and causes on terminal failures, pin exact serialized StreamData
bodies generated from the production typed builder, including null and present
device names. Field order is fixed: `state` first, then `source_addr` for
`foreign_attempt`; for `claimed`, `device_name`, `source_addr`, `fingerprint`, `already_paired`.
See that directory's README for regeneration and reader rules.

### Confirm (mutate)

```json
{"method":"callosum.pairing_qr_confirm","params":{"window_id":42,"words":"river apple cloud lamp"}}
```

```json
{"result":"granted"}
```

If the phone sent an Android proof, the reply also has `proof` with the state and
reason that were recorded, as in `callosum.devices_read`:
`{"result":"granted","proof":{"state":"waiting","reason":"list_too_old"}}`. An
attest-only window with a refused Android proof ends without a prompt, because
nothing is granted. Its reply is `mismatch` with the `proof` that says why.

The window must first be pending. A blank answer declines it; for an
attest-only window callosum checks the four words before asking the operator.
Callosum requests per-call approval via `ModuleHandle::confirm_enrollment` (an
`operator.confirm` with kind `"enrollment"`, which the daemon always prompts
for) on the original caller route. The prompt is
`Pair "Phone" (key 4744 56dd) as a phone with "mobile" access? It can then use sign-ins and keys and confirm things here.`
The last sentence stands in every question about a `phone` or an `app`, because
the yes allows this whatever group the device gets. It is missing for a `sim`,
which gets neither, and for an Android phone whose proof was refused: there the
question says why the phone can't approve. An attest-only window asks
`Count "Phone" (key 4744 56dd) as running a verified release of Alfonso? It can then use sign-ins and keys and confirm things here.`
While the proof waits, the question is `Count "Phone" (key 4744 56dd) as running a release of Alfonso? It can use sign-ins and keys and confirm things here once Google's list of withdrawn keys is loaded.`
The registry device name and the operator-chosen profile group pass through
`fed_core::pairing::display_safe`, and the short key is the first eight
fingerprint characters. If a prompt would exceed the daemon's 200-scalar limit,
the names of the device and of the group are shortened with an ellipsis, the
longest first; everything else stays whole. The prompt never includes the words. Set a consumer call
timeout of at least 300 seconds for this operation (the SDK's operator-confirm
deadline is 290 seconds).

Decline, unavailable presence, unsupported confirmation and other confirmation
errors return `fed_operator_confirmation_refused` with the
[reason](#why-a-confirmation-is-missing) without consuming the window
or granting trust, so the same window can be confirmed again. At the Locked safety level the daemon refuses without
prompting (`operator_presence_unavailable` with reason `app_only`); that
refusal is `fed_operator_app_only`:
`This computer's safety level allows this change only from the Alfonso app.` Its existing expiry still applies. Cancellation before approval
also refuses without consuming the window. Once approved, cancellation does not
race the commit: callosum reports the actual result. When the device has sent a
release-build proof that is still being verified, callosum waits for that
check, at most until the window's deadline, before it reads the window for the
prompt and again before the recheck, so a valid proof is never taken for an
absent one. A device that sent no proof is never waited for. On approval, callosum
rechecks the pending transcript and configuration revision and then checks
the words and commits the pairing or proof in the store. Matching words return
`{"result":"granted"}` once; a
mismatch returns `{"result":"mismatch"}` and declines the window. The store can
also refuse right words. The result is then `mismatch`, too, and the window is
declined, but the reply has one member more, `reason`:

| `reason` | Meaning |
| --- | --- |
| `device_not_available` | The account's list doesn't have the device any more, the account removed it, or its trust was ended here |
| `device_changed` | The device's trust here, or its enrollment in the account, changed after the scan |
| `paired_otherwise` | The device is paired here as a computer, through an organization, or in a way that isn't known any more. It must be unpaired first |
| `not_a_verified_phone` | An attest-only window whose phone isn't a verified phone here any more |
| `no_proof` | An attest-only window to which no valid proof came. A refused Android proof has `proof` instead |

`test-vectors/pairing-qr-watch-v4/confirm.json` has each of these replies. Without `reason`
and `proof`, the words were wrong or blank. Never call the words wrong when one of
the two is there, and treat an unknown `reason` as "the device couldn't be paired".
A pairing with a phone, a simulator or a desktop app that is still there is no
reason to refuse: the new one replaces it (fed-wire §3.6), and an open session of
the device ends. Repeating confirmation on a
terminal window returns `fed_pairing_not_pending`, without prompting again.
While one confirmation of a window is in progress, another for the same window
returns `fed_pairing_busy` without prompting. If the window ends while the
prompt is open (cancelled by `pairing_qr_cancel` or `pairing_cancel`, replaced,
past its deadline, or its device's connection closed), callosum withdraws the
prompt request and returns `fed_pairing_not_pending`.
Words are never logged or reflected in errors.

The subc daemon applies a 30-second operator-prompt backoff after a person
declines, keyed by `(module_id, principal)`. A retry from callosum with the same
Direct principal during that interval is refused without another prompt, even
on a new route or QR window. Unavailable presence and prompt timeouts do not
start this backoff. Callosum still leaves the window pending; its confirmation
deadline continues running. If the person just declined, `ck` should tell them
to wait 30 seconds before trying again, not automatically retry in a tight loop.
From SDK 0.30.5 on, the SDK reports the daemon's backoff reason as
`OperatorConfirmError::Backoff`, distinct from a person decline. Callosum maps
it to `fed_operator_confirmation_backoff` and still leaves the window pending.
When the SDK supplies a remaining duration, the error detail contains that exact
unsigned `retry_after_ms` value, including zero:

```json
{"code":"fed_operator_confirmation_backoff","message":"You declined a moment ago, so this computer didn't ask again. Try again in 29 seconds. The code stays valid for two minutes after the scan, so you don't have to scan it again.","detail":{"reason":"declined","retry_after_ms":29000}}
```

Older daemons may supply the backoff reason without a duration. In that case
`retry_after_ms` is absent, not null or an invented default. All other operator declines and unavailable confirmation still use
`fed_operator_confirmation_refused`. `ck` can distinguish a policy backoff
from another refusal and use the supplied remaining duration before retrying.

Other typed refusals: `fed_not_ready` during startup or without a listener,
`fed_target_unavailable` on store/profile/encoding failures or unavailable LAN
hints, `fed_bad_request` for an unknown exposure group, `fed_pairing_not_found`
when watching or cancelling an unknown window, and `fed_pairing_not_pending`
before confirming any window that is not currently pending.

### Cancel (mutate)

Request and reply bodies on callosum's local management surface:

```json
{"method":"callosum.pairing_qr_cancel","params":{"window_id":42}}
```

```json
{"result":"cancelled"}
```

`pairing_qr_cancel` ends an active QR pairing window early without opening a
system prompt (`operator.confirm` is never called, and a `confirm` param is
`fed_bad_request` like any unknown field). It has the same caller rule as open,
watch and confirm: only `Principal::Direct` (`fed_not_authorized` otherwise,
including a paired device session or another module), never federated
(`fed_not_exposed` even when exposed), and strict `{"window_id": <integer>}`
params (`fed_bad_request` on missing or non-object `params`, and on missing,
wrong-type or unknown fields). Its manifest
kind is `mutate` and it is not a watch operation. Because cancelling only takes
access away, it is allowed at the Locked (`access_changes_from: "app_only"`)
safety level for a direct caller; it is not refused with `fed_app_only`.

- A window in `open` ends at once: its code can no longer claim a handshake from
  that moment, its pairing secret (PSK) is erased as on expiry, and its store
  state becomes `declined`.
- A window in `claimed` or `pending` (a phone has claimed it or waits for
  confirmation) is declined, as blank words in `pairing_qr_confirm` decline it:
  its store state becomes `declined`, and a phone in quarantine is sent the
  `declined` pairing result frame (the same one blank words send). A phone stuck
  between claim and pending can never advance to pending afterwards.
- Both cases reply `{"result":"cancelled"}`. The watch on that window receives
  the terminal notice `{"state":"declined"}` and then ends with StreamEnd.

A window that has already ended (`granted`, `declined` or `expired`, including
one past its lifetime or confirmation deadline that is retired as expired on
this call) returns `fed_pairing_not_pending` and changes nothing further: no
state change and no new audit row. A pairing that was already granted is never
taken back by cancel; its roster grant stays in place. A `window_id` with no
window row returns `fed_pairing_not_found`. A store or task failure returns
`fed_target_unavailable`; before the pairing runtime is installed it returns
`fed_not_ready`.

Racing a confirmation of the same window:

- While a confirmation of the window has its system prompt open, the cancel
  wins: the window ends `declined`, that prompt request is withdrawn (the same
  end-of-window rule described under Confirm above), and the confirmation
  answers `fed_pairing_not_pending`.
- Once a confirmation has been approved and is committing in the store, cancel
  serializes behind that commit rather than undoing it. If the commit granted
  the window (or otherwise ended it), cancel then answers
  `fed_pairing_not_pending` and the committed result stands.

The audit row written when a window is cancelled is the `pair_qr` audit row a
declined window writes today (decision and outcome `declined`, with the blank
typed-words audit hash). Two cancels at the same moment, like a second cancel
later, never write a second cancel audit row: exactly one transition wins.

This works for `--attest` windows too (`open`, `claimed` and `pending`): it ends
the window without recording a release-build proof or changing the phone's
class or group, and a prompt open for an attest-only confirmation is withdrawn
the same way.

`ck callosum pair --qr` uses this operation on Ctrl-C (while waiting for a claim,
entering the words, or awaiting confirmation) instead of leaving the window
valid until expiry. When this call cancels the window the CLI prints that it
cancelled and no device was paired; if the window had already ended the CLI
reports `window already ended`.

See [`pairing-qr-ops-v3`](../test-vectors/pairing-qr-ops-v3) for generated cancel
requests and outcomes alongside the v1 open cases.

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

Build the test daemon from a checkout of the subc daemon's source
(`subconscious`) next to this repository, then run the test from callosum:

```sh
cargo build --locked --manifest-path ../subconscious/Cargo.toml -p subc-core --features test-support --bin ck-subc-under-test
CALLOSUM_OPERATOR_TEST_DAEMON="$(realpath ../subconscious/target/debug/ck-subc-under-test)" \
  cargo test --locked -p fed-module --test it qr_pairing::pairing_qr_management_scripted_operator_and_subscription -- --ignored --exact --nocapture
```

If `CARGO_TARGET_DIR` is set, use the actual daemon artifact path instead. Run
without `SUBC_MODULE_ID` or a launch nonce: the test process is a direct client.

## The account's devices: `callosum.account_devices_read`

This local query takes exactly `{}`. It checks that the daemon identified the
caller as direct before checking params. Other callers get `fed_not_authorized`;
direct callers with any other params get `fed_bad_request`. The operation is never
federated and does not need the pairing hub. It reads the local store without
asking the account service.

The reply names this computer's currently selected account (`account_id`, 26
characters), whether the account service is connected now (`live`), and a
nonempty `devices` array sorted by `account_device`. When present, `as_of_ms` is
the Unix millisecond time when this process last applied a signed list or list
change for the account. This time is kept only in memory; losing the connection
does not erase it, but a restart does. A cached verified list can be read with
`live: false`.

- `account_device` is the device's X25519 public key (64 lowercase hex characters).
- `name`, when known, is the display-filtered account name. This computer falls
  back to its system name if it has no displayable account name.
- `kind` is `computer` if the signed registry row advertises `fed-serve`, or if
  the row describes this computer. Otherwise it is `other`.
- `platform` is included when known. `this_computer` is always a boolean and
  identifies this computer's row, which is included even if the list didn't name
  it. Removed and revoked peers don't appear.
- `online` is the account service's report on the current connection, absent
  when unknown. `last_seen_ms` is included only for a known offline device with
  a nonzero, JSON-safe Unix millisecond time, as in the pairing-candidate read.
- `machine_id` (32 lowercase hex characters) is this computer's recorded id or
  the id bound in another device's local roster row at pairing. A session's
  unpaired claim is not a binding. Unknown ids are omitted.

Optional members are omitted, never `null`. With no selected sign-in the
operation refuses with `fed_not_ready` and `detail.reason: "not_in_account"`.
With a sign-in but no verified list for that account and signing key it refuses
with `fed_not_ready` and `detail.reason: "no_device_list"`. An unreadable store
is `fed_target_unavailable`.

Samples: [`account-devices-v1`](../test-vectors/account-devices-v1/README.md).

### What the CortexKit service hears about them: `restore.computers_seen`

A restore onto a new computer asks the person once, and that question can name the lost
computer and remove it from the account. The plan behind it comes from the `ck`
program, and any other program of the same user can write one. So the CortexKit service takes neither the name
nor the entry to remove from the plan alone: it compares both with what Connected Devices
tells it over its own registered connection.
Connected Devices does so from 0.1.10 on, and the service listens from core 0.25.56 on.

- The report has the `account_id` and all computers of the account, each with
  `account_device`, `fingerprint` and `name`. A computer is an entry whose signed row
  advertises `fed-serve`, which a device does if others can connect to it (a phone
  doesn't), and this one. `name` is absent if the account has none that can
  be shown. The entry whose key this computer holds now has `this_computer: true`; the
  service never removes that one, even if a lost data folder left a second entry of the
  same computer.
- It's sent after each registration with the service and whenever one of these facts
  changes. If this computer isn't in an account, or has no signed list yet, the report is
  empty and has no `account_id`, and the service forgets the last one.
- The service finds the lost computer by `fingerprint`, which Backup and Restore writes
  into each backup. A device keeps its fingerprint when it's removed and joins again; a
  computer that lost its Connected Devices data gets a new one. There's no `machine_id`
  here, because this computer knows that only for computers that are paired with it, and a
  new one isn't paired with the one it replaces.
- An older service refuses the report. Connected Devices then sends the next one after
  the next registration or change.

## Local computer pairing: `callosum.pairing_candidates_read`, `callosum.pairing_candidates_watch`, `callosum.unpair`

These operations require the daemon-stamped `Principal::Direct`; module,
unverified and absent principals receive `fed_not_authorized`. They are never
federated (`fed_not_exposed`), even when explicitly exposed. Request and reply
bytes are pinned in `test-vectors/computer-pairing-ops-v16/`.

`callosum.pairing_candidates_read` (query) takes `{}` and replies
`{"registry":"synced"|"waiting","devices":[{"fingerprint","name","platform","state","online"?,"last_seen_ms"?}],"automatic_shares":[{"module","share","label","description"?}]}`.
The rows are the account registry names the `ck callosum pair` picker lists,
limited to computer platforms (`macos`, `windows`, `linux`), without this
computer's own key, ordered by name. `name` passes through
`fed_core::pairing::display_safe`. `state` is `available` (no roster row, a
pending one, a pairing that ended because this computer was removed from the
account and joined it again, or one that is held back since this computer's store
was restored), `paired` (effectively verified on the roster) or `unavailable`
(tombstoned, or revoked, dissolved or suspended on the roster). When this computer
joins again after a removal, it remembers which computers were paired with it. The
other computers drop their half when they see the re-enrollment, so each of these
is `available` until it is paired again; its roster row stays as it is until then.
A computer that is held back (`tunnel` is `closed:restore_unconfirmed` in
`devices_read`) is `available` until the account's list releases it or it is paired
again. The other computer knows nothing of the restore and lists this one as `paired`,
so a person has to unpair this computer there before the two can be paired.
`registry` is
`waiting`, with no devices, until this computer holds a signed account device
list for its selected credential. Other params receive `fed_bad_request`; a
store failure receives `fed_target_unavailable`.

Two optional members of a row say whether that computer is connected to the
account service, so that a person can tell a computer that will answer from an
old entry. They are for display only and decide nothing: `state` and the list
itself don't depend on them.

- `online` (boolean) is what the newest signed row or change for this computer
  said, on this computer's present connection to the account service.
- `last_seen_ms` (integer, unix milliseconds) comes from the same row, and only
  with `online: false`. It is never 0: if the service has never seen the
  computer, or its number is above 2^53 - 1, the member is absent and
  `online: false` stands alone.

**Absent `online` means "not known", never "not connected".** Both members are
absent from every row while this computer has no established connection to the
account service, and from a row that the service hasn't named on this connection.
A reader must not guess a state then.

`automatic_shares` lists what computer pairing turns on by itself right now, in
each module's own words. It is the same for every candidate. Only switches
declared in the live catalog appear, ordered by module and then share. Each row
uses the switch's declared `label` and includes `description` only if declared.
If no automatic switches are currently declared, the list is empty.
An automatic share turns anything on only while its module declares it.

`callosum.pairing_candidates_watch` is the same query with `delivery: "watch"`
and `{}` params. The first notice is exactly the read's full snapshot; later
notices are fresh full snapshots only when their body changes, at most once per
second. A new `last_seen_ms` alone sends no notice; the next notice carries it.
Committed signed-registry, roster and tombstone changes, live catalog
declaration changes, a computer's changed `online` and the end of the connection
to the account service wake the watch; it does not periodically reread the candidate
list. To notice CLI writes from another process, an open watch additionally
compares SQLite `data_version`
every 10 seconds on the blocking pool, rereading only when that revision moves.
This local backstop makes no cloud request and stops when the watch closes.
Store errors use the read's typed refusal. Cancellation, route teardown, module
draining and process shutdown end the watch with `StreamEnd`. Notice sequences
are pinned in `test-vectors/local-management-watches-v3/`.

`callosum.unpair` (mutate) takes `{"fingerprint": <32 lowercase hex>}` and
replies `{}`. It removes the peer's saved device configuration and retires its
roster row in one transaction. There is no separate profile edit. Callosum
refreshes its device list after commit. A malformed fingerprint or extra params
receive `fed_bad_request`. If a well-formed fingerprint names a peer in neither
the saved configuration nor the roster, the reply is `fed_not_paired`, so a
client can treat it as already unpaired. That code only ever reaches a local
caller: `callosum.unpair` is never federated. A storage failure receives
`fed_target_unavailable`. What the account says about the device stays, so an
unpaired computer still in the account is at once `available` in
`pairing_candidates_read`.

## Computer page and actions for paired phones

These six operations are on module `callosum`. They are served only on an
ordinary federation session authenticated as a current, paired production phone,
with live release proof bound to its static key and its current local pairing.
The computer derives the caller from the session, not from parameters. A device
is **current** if it is effectively verified, neither suspended nor removed, and
not under a restore hold. A vault hold does not affect this surface.

The eight operations appear in an admitted session's catalog with the kinds below;
the watch appears only when the session negotiated subscriptions. They are
absent from other catalogs. A computer, app, development or unproven phone,
simulator, or share session receives `fed_not_exposed`. An explicit profile
entry cannot grant access, and no profile entry or per-device switch is needed
or can restrict access. Direct CLI and local module calls receive
`fed_bad_request`, as for an unknown method. Fenced or replaced sessions retain
the existing `fed_session_closed` or `fed_admission_fenced` refusals, which say
nothing about another copy of the effect.

| Operation | Kind | Params |
| --- | --- | --- |
| `callosum.computer_page_read` | query | `{}` |
| `callosum.computer_page_watch` | watch | `{}` |
| `callosum.phone_rename` | mutate | `{"name":"Studio"}` |
| `callosum.phone_introduce` | mutate | `{"left":"<fingerprint>","right":"<fingerprint>"}` |
| `callosum.computer_approval_deliver` | mutate | `{"statements":"<JSON array as text>"}` |
| `callosum.computer_approval_ready` | query | `{}` |
| `callosum.phone_unpair` | mutate | `{"fingerprint":"<fingerprint>","pairing_id":"<id>"}` with optional `approval` |
| `callosum.phone_leave` | mutate | `{"pairing_id":"<id>"}` |

[`test-vectors/computer-page-v1/`](../test-vectors/computer-page-v1/) contains
recorded requests and outcomes, including the first watch notice, approval
bytes, and readback after a lost unpair reply.

### A phone tells this computer about an addition

`callosum.computer_approval_ready` returns `{"ready":true}` or
`{"ready":false,"reason":"no_approval_key"}`. The other false reasons are
`app_only` (this computer takes access changes only from its own app) and
`pairing` (this pairing cannot authorize an addition). This is separate from
`callosum.consent_key_status`; that reply is unchanged.
On v0.1.17, a phone with no explicit exposure for `callosum` gets `fed_unknown_module`
when it calls this operation, not a `ready` reply.

`callosum.computer_approval_deliver` takes the array of signed statements as a
JSON string, in the form of [the phone's statement](add-computer-wire.md#5-the-statement-of-a-phone).
Only a current phone on its own verified session may call it, without any
operation list. The signed statement has to name that phone as approver and
match this computer and its current pairing with the phone. A statement that
cannot be checked for this recipient is refused as `fed_bad_request`.

- `{"state":"granted"}`: this computer has accepted the pairing.
- `{"state":"waiting","reason":"time","works_at_ms":1798744014085}`: it
  cannot work here before this Unix time in milliseconds. Other waiting reasons
  are `account` (the computer isn't in this computer's account list yet) and
  `person` (somebody needs to answer here); they omit `works_at_ms`.
- `{"state":"refused","reason":"expired"}`: this decision will not grant.
  The other reasons are `ended`, `removed`, `changed`, and
  `machine_already_paired`.

The same statement again reads the current answer without starting the wait
over. This computer reads copies carried by the account service the same way;
the carrier's identity does not authorize an addition.

The local device inventory (`callosum.devices_read` and its watch) omits
`adding` unless there are waiting additions to show. It is an array of
`{"name","state":"waiting","reason","allowed_by"}` with `works_at_ms` for
`time`. A computer added this way has `introduced_by.kind` set to `phone` or
`approval`; an ordinary introduction keeps its existing fields. The optional
`waiting_there: true` says that an approved computer has not connected yet:
someone has to press **Continue** on that computer.

### Page snapshot and watch

The read reply and every watch notice, including the first, use the same full
snapshot. For example:

```json
{
  "computer": {"fingerprint": "11111111111111111111111111111111", "name": "Studio"},
  "phone": "22222222222222222222222222222222",
  "main": null,
  "served_at_ms": 1790000000000,
  "can": {"rename": "yes", "leave": "yes"},
  "devices": [
    {"fingerprint": "22222222222222222222222222222222", "name": "Phone", "class": "phone", "pairing_id": "p1", "connected": true, "can": {"unpair": "self"}},
    {"fingerprint": "33333333333333333333333333333333", "name": "Office", "class": "computer", "pairing_id": "p2", "connected": true, "last_seen_ms": 1789999999500, "can": {"unpair": "check"}},
    {"fingerprint": "44444444444444444444444444444444", "class": "computer", "pairing_id": "p3", "connected": false, "can": {"unpair": "yes"}}
  ],
  "missing_links": [
    {"left": "33333333333333333333333333333333", "right": "44444444444444444444444444444444", "state": "not_paired", "can": {"introduce": "yes"}}
  ]
}
```

- All fingerprints are 32 lowercase hex characters. Display names are resolved
  by fingerprint and sanitized as in `callosum.device_names`; absent, blank and
  fingerprint-equal names are omitted.
- `computer` identifies the serving computer. `phone` is the caller's
  fingerprint. `main` has the same shape as `computer` and is the usable main
  computer (`hub` in `devices_read`), which can be this computer. It is `null`
  if none is chosen, or the choice is unusable or no longer paired. The page
  does not include `unpaired_hub` or another computer's conflicting choice.
- `devices` lists only current devices, including the caller. `class` is
  `computer`, `phone`, `app`, `sim` or `unknown`. A `pairing_id` is the opaque
  generation of the named device's pairing, as in `paired_devices_read`; it is
  not a session ID and is not unique across devices. `connected` is true only
  for an established tunnel, and `last_seen_ms` is present only when known.
  Both `last_seen_ms` and `served_at_ms` are Unix milliseconds.
- Membership, pairing IDs, eligibility and permissions describe one consistent
  snapshot. Connection and last-seen information is used only for the same
  pairing; otherwise `connected` is false and `last_seen_ms` is omitted. A
  read is refused if the caller is no longer current.
- `missing_links` is always an array. Each row has the
  [`devices_read`](#local-device-inventory-callosumdevices_read) link semantics:
  `not_paired`, `waiting` (with optional `waiting_for` and `on`), or `refused`
  (with optional `reason` and `on`). `left` and `right` identify two distinct
  `computer` rows in `devices`; `on`, when present, identifies one of those
  two. A computer's link report from an earlier pairing counts as no report,
  both on the page and when checking an introduction.

The page exposes only these fields, not the full local inventory: no addresses,
credentials, configuration, grants, audit text, transport keys, endpoints,
module lists or private errors.

`can` describes what is known at snapshot time, not a grant. The page and the
action use the same checks to decide eligibility. An unreadable or unknown fact
yields `unavailable`; a read failure never means that no approval is needed.

| Action | Value | When |
| --- | --- | --- |
| `rename` | `yes` | This computer is signed in. |
| `rename` | `not_signed_in` | This computer has no account credential. |
| `leave` | `yes` | Always for a current caller. |
| `unpair` | `self` | This is the caller's own row; use `phone_leave`. |
| `unpair` | `check` | The target can approve and the caller has a registered approval key for this pairing. |
| `unpair` | `unavailable` | The target can approve but the caller has no registered approval key for this pairing. |
| `unpair` | `yes` | Another device is confirmed not to be able to approve. |
| `introduce` | `waiting` | An introduction of this pair is running. |
| `introduce` | `yes` | The link is `not_paired` or `refused` and an introduction can be made now. |
| `introduce` | `unavailable` | A pairing is too old to vouch for, or `access_changes_from` is `app_only`. |
| Any action | `unavailable` | A fact needed to decide is unreadable or unknown. |

A safety level known only to the confirmation service shows in the answer to
`phone_introduce`, not in `can`.

Subscribe to `computer_page_watch` rather than polling the network. It follows
the bounded federation watch rules and ends on loss of authority. After the
initial notice, changes to keys, pairings, restore holds, connections, account,
names, main computer, introductions, rights, or `access_changes_from` are
reflected within one local inventory re-read. The watch uses inventory change
signals where available and otherwise re-reads locally once a second while open.
Notices are at least one second apart; changes within that interval coalesce.
Changes only to `served_at_ms` or `last_seen_ms` do not send a notice, but every
notice carries fresh times where known. If a full snapshot exceeds the negotiated
body limit, the read gets `fed_body_too_large` and the watch ends `lagged`, even
at open (see [fed-wire §8.9](fed-wire.md#89-subscriptions)). Neither operation
truncates a list to make it fit.

### Mutation outcomes and effect IDs

The four mutations use the ordinary federation effects ledger and accept only
the parameters listed here. A reply of `{}` means the change completed, except
for `phone_introduce`, where it means the introduction was accepted, not that
the computers are paired. There is no offline scheduling. The computer audits
the operation, authenticated caller and target, and the outcome, including
refusals, without storing signatures, secrets or raw parameters in the audit.

Exposure, session fences and the ledger's disposition of a known, fenced or
expired effect ID take precedence over checking parameters. For a fresh,
admitted change the first failing check in this order decides the reply:

1. Parameter shape and values.
2. The caller's pairing and authority at execution.
3. The target or the introduced computers and their pairings, where applicable.
4. The target's approval eligibility, then the caller's registered key, then
   the approval proof, where applicable.

The final action rechecks that the caller is still current, under the same
pairing and still a production phone, including after any wait. Ending or
replacing the session under that pairing does not cancel an already admitted
mutation or require a new session proof. Re-pairing the phone does cancel the
change; so does loss of the authority required at the final check, such as
withdrawal of the proof on which the phone's production class depends.

The four codes without a `fed_` prefix are returned as written, not wrapped in
`executor_error`. Existing federation routing, authority, deadline and ledger
errors keep their meanings.

| Condition | Code | Changed? | What the phone does |
| --- | --- | --- | --- |
| The peer is not admitted to this surface. | `fed_not_exposed` | No | Nothing. |
| Malformed or extra parameters, including an `approval` of the wrong JSON type or with a missing or extra member, a non-safe-integer `issued_at_ms`, an invalid name, or equal `left` and `right`. | `fed_bad_request` | No | Fix the request. |
| The target can approve, the caller has a registered key, and no `approval` was sent. | `approval_required` | No | Sign and send as a new change. |
| The caller has no registered key and either the target can approve or an `approval` was sent. | `approval_invalid` | No | Register its key and read the page again. |
| A well-formed `approval` has bad base64url or DER, is expired or from the future, or is signed incorrectly. | `approval_invalid` | No | End the attempt and read the page again. |
| The caller, target or an introduced computer has a different pairing, or the target or an introduced computer is no longer current. | `pairing_changed` | No | End the attempt and read the page again. |
| Rename while signed out, unable to connect for that request, or refused by the account service with 400, 401 or 404; unpair of the caller itself; no such missing link; introduction already running; pairing too old; `access_changes_from` is `app_only`; the question is declined, times out, is busy, held back or impossible to ask; the caller no longer qualifies under the same pairing; store or key unreadable or module not ready before any change; a retirement that was taken back. | `not_available` | No | Show the safe explanation and read the page again. |
| The same effect is still running or its outcome is unknown. | `fed_seq_fenced` | Maybe | Leave it to SDK recovery and read the page; do not resend. |
| The change may have happened but its result is unknown, including a rename that may have been sent without an answer or that returned a status other than 200, 400, 401 or 404. | `fed_dispatch_ambiguous` | Maybe | Leave it to SDK recovery and read the page; do not resend. |
| After retirement, a new pairing presents an effect ID at or below the old incarnation's retirement floor. | `fed_outcome_expired` | No new change; not an answer for the old effect | Do not resend or infer a result for the new pairing. |

An identical request that arrives again on the wire keeps its effect ID. Under
the same pairing, while the ledger retains a completed outcome, it replays the
recorded reply and neither runs nor asks again. Reusing the ID of a refusal with
different parameters does not authorize anything. `fed_seq_fenced` is not a
result: the effect may already have run.

An app may send the same change under a new effect ID only after a definite
`approval_required`, and MUST sign the new request. Only the existing SDK
recovery may reconcile an unsettled change: it asks the federation ledger for
the original effect's outcome using `effect_status` (see
[fed-wire §8.8](fed-wire.md#88-the-effect-ledger)). Apps MUST NOT resend an
unsettled change or a fenced ID, or report that a change was not sent or did not
happen when the outcome is uncertain.

Retirement ends replay. For each client incarnation, it expires every sequence
up to the highest one the computer had seen from that phone. Under a new
pairing, those effect IDs get `fed_outcome_expired` without running, whether the
old change ran, is still settling, or never arrived. An old `{}` is not a
departure from the new pairing. Only an ID above the floor or from a new
incarnation can reach the operation as a fresh change.

The phone MUST discard every unsent change when its own pairing changes.
`phone_leave` names the caller's pairing, and a signed `phone_unpair` binds both
pairings. An unsigned unpair names only the target's pairing: the computer
cannot tell that the caller re-paired after composing it and does not promise
to refuse it under a fresh effect ID.

A row missing from the page ends the attempt but is not proof of unpairing: a
suspended device or one under a restore hold is also absent and can return with
the same pairing ID. The phone MUST NOT report success from a missing row or
automatically repeat the action against a pairing that appears later.

### Rename this computer: `callosum.phone_rename`

Send `{"name":"Studio"}`. This changes only the serving computer's
push-rendezvous registry name, not its account service label. It uses the
[`callosum.rename`](#rename-this-computer-callosumrename) name limits: 1 to 64
UTF-8 bytes, with no control characters, surrogate code points or `|`. It does
not prompt and is the only one of the four mutations that requires an account
credential.

HTTP 200 from the account service gives `{}`. The account can have stored a
numbered name, as for `callosum.rename`; the device list shows it. Failure to connect for that HTTP
attempt is `not_available`, as are 400, 401 and 404; the status of the standing
service connection does not tell whether this attempt connected. A request
that might have been sent without an answer, and any other HTTP status
(including 429 and 5xx), give `fed_dispatch_ambiguous`.

### Introduce two computers: `callosum.phone_introduce`

Send `{"left":"<fingerprint>","right":"<fingerprint>"}` for two distinct
current computers with a current missing link that is not already waiting. No
account credential or extra pairing permission is required. The computer asks
the same two-computer question as `callosum.introduce`, with confirmation kind
`enrollment`. It goes to every eligible device, including the phone that
asked. This is separate from the introduced computer's own `introduce_ask`
question, which is unchanged. Only a person's yes counts; there is no shortcut,
unsupported-platform fallback or typed confirmation token for the phone.

If `access_changes_from` is `app_only`, the computer refuses without asking.
It also checks the setting again after a yes, before storing the introduction;
a yes from the Alfonso app does not override it. The confirmation service can
itself refuse without asking when its safety level permits changes only in the
app. The phone then gets `not_available` with a safe explanation, not a
different `can` value.

The computer checks that the link is still missing after the yes and that all
three devices are still current under the pairings they had when the question
was asked. It refuses if another introduction of the pair has started. `{}`
means the yes was received and this introduction was stored. The phone then
follows `missing_links` for progress.

Clients MUST allow at least 300 seconds for this call. If its deadline expires
before admission, nothing runs, so a timeout alone does not prove that a
question is open. If the deadline expires after admission, a yes within the
question's 300 seconds can still count. If the federation dispatch bound ends
the mutation, the question is withdrawn, a later yes stores nothing and the
outcome is unknown. Use the same [effect recovery rules](#mutation-outcomes-and-effect-ids)
instead of resending the introduction. The phone sends `callosum.presence_answer`
**as a query on the same session**; it must not wait for the pending mutation's
reply before answering.

### Unpair another device: `callosum.phone_unpair`

Send the target's `fingerprint` and `pairing_id` from the same page row, with
`approval` only when supplying a proof. The computer selects the exact
fingerprint first, then checks the pairing ID. Another current device can be
unpaired regardless of how it was trusted here. To unpair the calling phone
itself, use `callosum.phone_leave`.

A check is required for a current device eligible to answer a presence question,
without requiring connectivity or opt-in, or for a computer authorized to
approve adding phones, apps or computers. A sleeping approver still counts.
A device confirmed unable to approve requires no signature, even if the caller
has no registered key. If a proof is supplied, the computer validates it even
for such a target. An unreadable key gives `not_available`, not a request to
sign or register. The action rechecks eligibility: a target that could not
approve when the page was read may require approval by the time of the request.

When required, send `"approval":{"issued_at_ms":1790000000000,"signature_b64url":"<signature>"}`.
Only the calling phone's strong consent key registered for its current pairing
counts, not a tap or vault key. Sign the UTF-8 bytes of the following object in
RFC 8785 canonical JSON, using ECDSA P-256 with SHA-256. Encode the DER signature
as unpadded base64url in `signature_b64url`.

```json
{
  "computer": "<serving computer fingerprint>",
  "issued_at_ms": 1790000000000,
  "phone": "<calling phone fingerprint>",
  "phone_pairing_id": "<calling phone pairing ID>",
  "target": "<target fingerprint>",
  "target_pairing_id": "<target pairing ID>",
  "v": "ck-phone-unpair/v1"
}
```

Use the fingerprints and matching pairing IDs from the page. `issued_at_ms`
is a Unix millisecond safe integer: take the page's `served_at_ms` plus the
elapsed time since that clock sample. Only `issued_at_ms` and the signature go
in `approval`; the computer reconstructs the statement from authenticated state
and the matched target. At the authorization instant, the proof's age
(`computer clock − issued_at_ms`) MUST be from 0 to 120000 ms, inclusive. This
is one clock reading after the computer has acquired the locks for retirement,
before the first write. A proof that expires while waiting is refused; one
that expires after the check still counts for that retirement. No proof
authorizes a later pairing.

Unpair and leave check authority and retire the pairing as one guarded change.
An authorization refusal leaves the pairing, roster and sessions unchanged.
If a failed retirement is confirmed to have been taken back, the reply is
`not_available`. If the result cannot be established, the reply is
`fed_dispatch_ambiguous` and the phone cannot assume the pairing was kept or
retired.

### Leave this computer: `callosum.phone_leave`

Send the caller's own `{"pairing_id":"<id>"}` from the page. No signature is
required. Under a fresh effect ID after re-pairing, an old pairing ID gives
`pairing_changed` and cannot retire the new pairing.

The computer commits the retirement before reporting success. From commit on,
no new call, watch or reconnect is admitted for that pairing, even while the
reply drains. The final roster check in `callosum.push_targets_read` drops the
phone if the check runs after commit, even if discovery began earlier. A target
that passed the check earlier is not recalled; `push_device_read` and
`push_submit` do not change.

The retirement waits to close its own sessions until the outcome and audit are
settled and the terminal reply is written on the departing session, if that
call has not already received a terminal. Settlement failure gives
`fed_dispatch_ambiguous`, not `{}`. The wait for settlement and the write
together cannot keep the retired pairing's sessions open beyond one session
goodbye window after commit. All those sessions close even if the reply could
not be written. Settlement can finish later. The wait does not delay unrelated
revocation, session replacement or shutdown.

A deadline, cancellation or session end before durable admission retires
nothing. After admission it does not stop the change, provided the final
authority check still passes. No second terminal is sent if the call already
had one, and no reply to it goes to a replacement session.

A lost leave reply means the result is unknown. A phone that is afterwards
refused as unpaired has left. A phone that can still connect under the same
pairing reads the page and leaves the unsettled change to SDK recovery. It
MUST NOT send the leave again.

## Whether this computer was replaced

When another computer of the account takes this computer's place and this one
is removed, Connected Devices learns it from `device_removed` (rdv-wire §3.3,
"Removed device") and keeps a local replacement row. It announces
`replacement/v1` in `capabilities.provides` for three operations. All three are
local only and never federated.

The body of `replacement_read` and every notice of `replacement_watch` is:

```json
{"replacement": null}
```

or:

```json
{"replacement": {"id": "9f8405f81a72fafbba4d45fb33404834", "by": "Studio", "at_ms": 1798286400000, "state": "replaced"}}
```

- `null` means: not replaced as far as this computer knows. `fed_not_ready`
  means: ask again — when the store isn't open yet or can't be read, read and
  watch refuse with `fed_not_ready`, never `null`. A watch that fails a later
  store read also ends with `fed_not_ready` and sends no `null` for it.
- `at_ms` is a JSON number, the account service's time. `state` is `"replaced"`
  or `"kept"`. `by` is the display-filtered name of the other computer, omitted
  when the account has no name for it. `same_key` appears only as `true`, when
  the other computer took over with a copy of the same key. `by` is absent then.
- `id` is 32 lowercase hex characters. Readers treat `id` as opaque (Connected
  Devices derives it so the same replacement has the same `id` even after a
  lost or restored store). For one `id`, `by` and `at_ms` never change; `state`
  changes at most once, from `replaced` to `kept`.
- A reader may compare two `at_ms` with each other, but never with a time of
  its own clock.
- A reader that was off can see `kept` first, without the `replaced` before it.
  Check `same_key` on either state, never infer it from a missing `by`. With
  `same_key: true`, the original takes back the same computer identity. Keep its
  membership and catch up with changes the copy made under that identity before
  writing. With a different key the replacement is a different computer. In
  neither case does `kept` alone prove that sign-in has finished.

Row rules:

- Written in the same store transaction as the removal sign-out: both commit or
  neither does. `replaced` and `kept` survive restarts, a new sign-in, a pairing
  and a change of account. It's in no trust backup, and a trust import leaves the
  local row alone.
- Only the newest row counts. Hearing the same `at_ms` again makes no second row
  and never turns `kept` back into `replaced`; an older `at_ms` is ignored. A
  newer `at_ms` is a new replacement with a new `id` and `state: "replaced"`, also
  after `kept`.

Starting with the version that supplies the copy information, the local CortexKit
service holds the modules of a replaced computer until the person answers there.

Operations:

- `callosum.replacement_read {}` (query): any local caller. Replies with the body
  above.
- `callosum.replacement_watch {}` (`delivery: "watch"`): any local caller. Sends the
  read body at once and then only when it changes.
  Nobody has to wait for it at start; the watch says the state when it's known.
- `callosum.replacement_keep {"id": "<32 lowercase hex>"}` (mutate): direct
  caller only (`fed_not_authorized` for any other caller). Keeps this computer
  as a new one by moving the present row from `replaced` to `kept`. Reply on
  success is the body above with `state: "kept"`.

`replacement_keep` runs behind the CortexKit service's "Verify it's you"
(`operator.confirm` with `kind: "operation"` and `operation:
"callosum.replacement_keep"`; listed in `confirm_operations` and not in
`routine_operations`, so the service always asks the person and never answers
by itself). On a server without a screen the question comes up in the terminal
of the command that called, where the person types their account password. The
question is one of two fixed forms (at most 200 characters; a very long `by`
name is shortened before it):

- With a name: `Keep this computer as a new one? The Fonsos and sign-ins that Studio took over stay there.`
- Without a name: `Keep this computer as a new one? The Fonsos and sign-ins that your other computer took over stay there.`

A caller should allow at least 300 seconds for `replacement_keep` because the
question can stay open. If the person declines or the prompt can't be shown,
nothing changes: the refusal is `fed_operator_confirmation_refused` or
`fed_operator_confirmation_backoff` with `detail.reason` as in [Why a
confirmation is missing](#why-a-confirmation-is-missing), and `message` ends
with `No change was made.`. A second call for a row that is already `kept`
answers with the success body and asks nobody. A well-formed `id` that is not
the present row (including when there is no replacement row) is refused with
`fed_bad_request` and `detail.reason: "not_current"`; an `id` that isn't 32
lowercase hex characters gets `fed_bad_request` with `detail.reason:
"invalid_id"`; other params get `fed_bad_request`.

Health: being replaced is not a fault. While the current row has `state:
"replaced"` and nothing else is wrong, health is `ok` with the summary `This
computer was replaced by another of your computers on 26 December. Keep using
the other computer. Keeping this one as new can delete Fonsos and chats here.` The
date is the day and month of `at_ms` in UTC. The sentence doesn't name the other
computer, because a person can copy it into a public report. Any fault has its own
status and summary, as on every other computer. When the row is `kept`, the
sentence is gone.

After a copy (`same_key: true`) took over and the person chose this computer
again, both have the same device key, and the copy goes on until the account has
told it. Until the account service has let this computer in again, Connected
Devices therefore connects to no paired device and accepts none: each one shows
the tunnel `closed:restore_unconfirmed`. Health stays `ok` and says that the
sign-in with `ck account login --pair` is left. Afterwards Connected Devices
reports `machine.account_told` to the CortexKit service, and repeats that until
the service has answered.

Command: `ck callosum keep-as-new` does the same in the terminal with no `id`
to pass. It reads `replacement_read` and calls `replacement_keep` with the
present `id`, so the service's "Verify it's you" comes up in that terminal. If
this computer isn't replaced it says nothing was replaced, and if it is
already `kept` it says so; neither calls `replacement_keep`.

Samples: [`replacement-v1`](../test-vectors/replacement-v1/README.md).

## Local computer pairing ceremony: `callosum.pairing_computer_open`, `pairing_computer_watch`, `pairing_computer_confirm`, `pairing_cancel`

These run the fed-wire §3.8 ceremony from the local side. All four require the
daemon-stamped `Principal::Direct`; module, unverified and absent principals
receive `fed_not_authorized` before anything is read. All four are never
federated (`fed_not_exposed`), even when explicitly exposed, on the call,
watch and share paths. Request and reply bytes, and a sample of every watch
state, are pinned in `test-vectors/computer-pairing-ops-v1/` (the second
slice of that folder).

`callosum.pairing_computer_open` (mutate) takes `{"fingerprint": <32 lowercase
hex>}` and replies `{"window_id": <integer>, "expires_at_ms": <integer>,
"app_may_allow_introductions": true}`. The last member says that
`callosum.pairing_computer_confirm` takes `app` together with
`allow_introductions: true` ([One question for a computer and
Alfonso](#one-question-for-a-computer-and-alfonso)). Without it the version is older
and refuses the two together. The
fingerprint must name a computer that `pairing_candidates_read` reports as
`available` and that the profile doesn't already name; otherwise the reply is
`fed_bad_request`. A computer that is still named from a pairing that ended when
one of the two computers was removed and joined the account again is accepted, and
so is one that is held back since this computer's store was restored. Opening ends any older computer pairing window, and its
sessions get `bye {code:"fed_pairing_expired"}`. The window lives five minutes.
Its role (dialer or acceptor) is frozen from the two keys, and the target's
registry coordinates are pinned for the grant. A computer with no machine id
yet receives `fed_not_ready`. Computer window ids start above 2^32, so an id
names one window across QR and computer pairing.

`callosum.pairing_computer_watch` (query, `delivery: "watch"`) takes
`{"window_id": <integer>}`. It emits the window's current state at once, then
each change, and ends after a terminal state. An unknown id receives
`fed_pairing_not_found`. Each event is one object. Readers ignore members they
do not know:

| `state` | Members | Meaning |
| --- | --- | --- |
| `waiting_for_device` | `peer_still_paired` (optional) | Nothing to reach yet (dialer), or waiting to be dialed (acceptor) |
| `connecting` | `peer_still_paired` (optional) | An attempt is under way; no code yet |
| `code` | `code` (`"NNN NNN"`), `confirm_by_ms`, `also_pairs`, `takes_place_of` (optional) | Compare this code; this operator must answer by `confirm_by_ms`, at first 120 s after the claim. After this operator's own yes, the same `code` comes once more with a later `confirm_by_ms`: the time that the other computer now has. Show that time; don't ask again |
| `peer_confirmed` | `code`, `confirm_by_ms`, `also_pairs`, `takes_place_of` (optional) | The other computer's operator said the codes match. `confirm_by_ms` starts anew then: this operator has 120 s from that yes |
| `paired` (terminal) | `name`, `confirmed_with` (`"prompt"` or `"typed"`), `took_place_of` (optional) | The local grant committed |
| `declined` (terminal) | `by` (`"here"` or `"peer"`) | An operator said the codes don't match |
| `expired` (terminal) | `by` (`"here"` or `"peer"`) | The deadline passed, or the window was cancelled or replaced, here or on the other computer |
| `failed` (terminal) | `reason`, `old_device` or `this_computer` (only with `machine_already_paired`) | See below |

`peer_still_paired: true` means the computer named by this window tried to
connect as a paired computer, not to start pairing. Show it as a hint to
unpair this computer on the other one, then pair again there. The command
uses `self.fingerprint` from `callosum.devices_read` for `ck callosum unpair`.
The hint stays while outgoing attempts go unanswered. It is omitted once a
pairing handshake with that computer succeeds, and is never stored or shown
on a terminal state. It does not change the window's deadline. See
[`computer-pairing-ops-v16`](../test-vectors/computer-pairing-ops-v16/README.md).

`also_pairs: [{"fingerprint","name"}]` names this computer's other paired
computers. After the pairing it introduces the new computer to each of them
(fed-wire §3.12), so show them before the person answers. It's omitted if there
are none. The other computer can't know these names yet: its own list has its own
other computers. Afterwards `missing_links` in `callosum.devices_read` says which
pairs still wait, and for what.

`takes_place_of: {name, fingerprint}` names an earlier pairing that the new one
can replace. The name is safe to show and the fingerprint is 32 lowercase hex
digits. It is offered only after the pairing frames are verified and only for
another verified, paired computer with the same machine ID and no established
session here, direct or relayed. A reconnect grace period alone does not count
as a session. The watch sends the current state again if a connection changes
whether replacement is available. Show the old name before asking if the codes
match, and tell the person to decline if the new computer is a copy of one still
in use. The old computer is left out of `also_pairs` while replacement is offered.
`took_place_of` has the same shape and appears only if the committed grant ended
that pairing. See [the v17 pairing samples](../test-vectors/computer-pairing-ops-v17/README.md).

`reason` is exactly one of `commit_mismatch`, `protocol` (a frame refused
under §3.8 Strictness, including an equal nonce), `device_changed` (the grant
was refused because the pinned coordinates changed or the device is no longer
a live account device), `confirm_failed` (the operator prompt was refused,
broke or timed out), `peer_failed` (the other computer's
`fed_pairing_failed`, or the connection dropped mid-exchange),
`interrupted` (the window was owned or consumed when this computer restarted
or shut down, or a local store write failed after the claim; nothing reopens
it; a process crash after journaling the old retirement but before the replacement
grant commits can leave neither pairing after restart, so pair again),
`grant_withdrawn` (the local grant committed, but the other computer
was unpaired, removed from the account or retired before its admission took effect; the
other computer is sent `fed_pairing_failed`) and `machine_already_paired`.

`machine_already_paired` means that another device paired here has the other
computer's machine id. That is usually the same computer under its old key, for
example after it was set up again. `old_device: {name, fingerprint}` is that
device; it is missing once the device is unpaired. The other case is a copy: the
disk of a computer, or a server image, that was made after CortexKit's first start
has the machine id of the original, and its vault, its message bus account and
its place for backups as well. Such a copy can't be made a computer of its own.
CortexKit has to be installed on a system that never had it, so make a server
image before CortexKit's first start. Nothing here can tell the two cases apart.
Without explicit consent to replace the earlier pairing, or while that computer
has an established session, the grant still refuses the collision.

If the other computer has this computer's own machine id, one of the two is a copy of
the other. The state then has `this_computer: true` and no `old_device`: there is
nothing to unpair, and only a new installation of the copy helps. A reader that
doesn't know the member shows `machine_already_paired` without a device.

On this failure the other computer is sent `fed_pairing_failed`. It has usually saved
its own half by then and shows `paired`; otherwise it shows `peer_failed`. In both
cases its half has to be unpaired too before the next attempt.

`callosum.pairing_computer_confirm` (mutate) takes `{"window_id": <integer>,
"match": <boolean>, "allow_remote_pairing": <optional boolean>, "allow_introductions": <optional boolean>, "take_place_of": <optional 32 lowercase hex>, "app": <optional object>}` and replies
`{}`. With `app`, the installed Alfonso asks for the pairing and for itself with
one question: see [One question for a computer and Alfonso](#one-question-for-a-computer-and-alfonso).
`allow_remote_pairing` and `allow_introductions` default to `false`; with
`match: false` they have no effect. The request is valid only while the window shows
its code (`code` or `peer_confirmed`), once; otherwise `fed_pairing_not_pending`
(or `fed_pairing_not_found` for an unknown id). `match: false` needs no
prompt. With `match: true`, send `take_place_of` only if the person was shown the
earlier pairing, using the fingerprint from `takes_place_of`. The service asks
about that exact pairing, or asks about an ordinary pairing if the old entry is
gone and no other device holds the ID. A malformed fingerprint or a fingerprint
with `match: false` gets `fed_bad_request`. If a different or ineligible device
holds the ID, or the named device now has a session, the reply is
`fed_pairing_not_pending` without taking the answer or ending the window. Read
the current watch state before asking again. The grant rechecks that the named
device is still the paired, offline computer holding the machine ID; it ends
the earlier pairing as an unpair and saves the new one in the same store
transaction. The new pairing inherits none of the earlier permissions or settings.
`match: true` first asks the daemon's operator confirmation with kind
`enrollment`. The question is
`Pair this computer with "<name>" (key <4 hex> <4 hex>)? Only if both computers show the code <NNN NNN>.`
With `allow_remote_pairing: true` it is
`Pair this computer with "<name>" (key <4 hex> <4 hex>)? It may then add your phones and Alfonso, to use sign-ins and keys and confirm things here. Only if both show <NNN NNN>.`
With `allow_introductions: true` as well it is
`Pair with "<name>" (key <4 hex> <4 hex>)? It may then add computers that share like it, and phones and Alfonso to use sign-ins and keys and confirm things here. Only if both show <NNN NNN>.`
With `allow_introductions: true` alone it is
`Pair this computer with "<name>" (key <4 hex> <4 hex>)? It may then add other computers here. They share like one you pair by hand. Only if both show <NNN NNN>.`
When replacing a pairing, the first question names the old computer with
`and end the pairing with "<old>"` or the shorter `instead of "<old>"`. The
permission sentences may use shorter wording with the same meaning. If the
question would exceed the daemon's 200-scalar limit, the names are shortened
with an ellipsis; the key, the code and what the other computer may do stay
whole. What a yes allows is what this question says,
whichever program sent the request: see
[What `allow_remote_pairing` allows](#what-allow_remote_pairing-allows). Every yes also turns on the
`automatic_shares` that `pairing_candidates_read` lists. The question has no room
for them, so a program shows them before it sends the request. An approval counts as `confirmed_with: "prompt"`. The daemon's
answer that this platform has no prompt (`operator_presence_unavailable` with
`reason: "unsupported_platform"`) leaves the direct caller's own answer as the
operator act, `confirmed_with: "typed"`. Every other outcome, including a
decline, a backoff, an unavailable prompt, a timeout or a cancelled request,
fails the attempt (`failed {reason: "confirm_failed"}`) and replies
`fed_operator_confirmation_refused`, with the
[reason](#why-a-confirmation-is-missing) unless the request was cancelled. At the Locked safety level the daemon
refuses without prompting (`operator_presence_unavailable` with reason
`app_only`); the attempt fails the same way but the reply is
`fed_operator_app_only`. If a paired phone or app has an approval key and
answers questions from other computers, the message is
`At the safety level Locked, this can be confirmed only in the Alfonso app or on a phone.`
If there is none, a computer without a screen could never confirm a pairing, so
the message says how to go on:
`At the safety level Locked, this can be confirmed only in the Alfonso app or on a phone, and none is paired with this computer yet. Choose another level first with ck safety, pair, then go back to Locked.`
If the paired devices can't be read, it is the first message. If the attempt ends while the prompt is
open (the window is cancelled or replaced, the code's deadline passes, or the
other computer declines or disconnects), callosum withdraws the prompt request
and replies `fed_pairing_not_pending`. The grant writes the peer to the roster as
a verified `computer` with the transcript's machine id, and adds a profile
entry with no `expose_profile`. So a new computer peer is granted only its
automatic shares and what `allow_remote_pairing` and `allow_introductions` allow.

#### What `allow_remote_pairing` allows

The other computer may add phones and desktop apps to this one, as after
`callosum.remote_pairing_permission_set` with `phone` and `app`. The permission is
saved in the same transaction as the pairing. It doesn't cover computers: only
`allow_introductions: true` lets the other computer pair further computers with
this one without a question here (the class `computer`, fed-wire §3.12). A request
with `app` may say `allow_introductions: true`, too, if the reply of
`callosum.pairing_computer_open` had `app_may_allow_introductions`. Otherwise it gets
`fed_bad_request`; offer `callosum.remote_pairing_permission_set` with
`computer: true` afterwards.

The new computer is always introduced to this computer's other computers, whatever
the person allows here. So the question also says
`"<name>" is then also paired with your <n> other computers.` (or
`"<name>" is then also paired with your other computer.`) before the condition with the
digits. This sentence is left out when it doesn't fit into 200 Unicode scalars beside
the rest and the whole name, so an app shows the names from `also_pairs` as well.

With the permission for apps, the other computer can also vouch for the approval
key of an app that it added (`callosum.approval_key_confirm`, fed-wire §3.10).
Such an app can then confirm things for this computer. This computer doesn't ask
again, so its question names that, too. The same holds for
`callosum.remote_pairing_permission_set` with `app: true`.

The question also names sign-ins and keys, so the first `app` that the other
computer adds within ten minutes after the pairing starts without the vault hold
(see `callosum.vault_hold_clear` below). This holds for the first `app` whose
grant is saved; an attempt that fails doesn't use it up. Phones and simulators,
every later app and an app added through another computer start as they do without
it. It ends early when the two computers are unpaired or paired again, and when
the permission to add apps is withdrawn, even if it's given again later.
Callosum keeps it in memory only, so after a restart of Callosum the hold
applies. It also applies where the system has no prompt (`confirmed_with:
"typed"`), because the person wasn't shown the question. The audit row of the
app's grant carries `"vault_hold": "none_first_app_allowed_by_pairing"` in its
detail.

#### Each computer's own Alfonso after adding by code

When two computers pair through the add-computer exchange or a phone's
statement, each lets the other add its own Alfonso. A computer that accepts
an introduction also gives this permission if a person answered the question
here, or if it accepted on the word of an introducer that may add apps here.
The introduction question that gives the permission says, “It may bring its
own Alfonso.” Pairing by six digits doesn't give this permission.

`callosum.devices_read` shows the permission as `remote_pairing.one_app: true`,
beside the usual `confirm_classes` containing `app`; other replies omit it.
The computer can vouch for the app's approval key as usual but can add only
one app at a time here. The same app can pair again. A different app is refused
with `not_allowed` until the first is no longer paired here. Turning `app` on by
hand replaces the narrow permission with permission for apps in general;
turning it off removes both. The permission ends with the computer's pairing.
An app added on the exchange, a phone's statement or a locally answered
introduction starts without the vault hold. Automatic introductions that only
rest on the introducer's permission don't lift it. An unconfirmed pairing after
a restore can't use this permission.

`callosum.companion_authorize` (mutate) takes exactly `{device_key, ed25519_key}`,
the app's two public keys as 64 hex digits each. Only a live route stamped
`operator_app: alfonso-desktop` may call it. If this computer joined through the
exchange and the person pressed Continue, Connected Devices asks the account
service to authorize the app. It asks nobody and replies with
`{companion_authorization, expires_at_ms}`; the expiry is a decimal string in
Unix milliseconds. The app uses that short-lived authorization to enroll in
place of the account token. It is good only for the account that this computer
is in: read that from `callosum.account_read` before the call and again before
enrolling, and start over if it changed. Connected Devices never saves or logs
the authorization. The
refusals `not_added_by_code` and `companion_not_allowed` mean to sign in to
Alfonso as usual. `not_accepted` means to finish adding this computer by
pressing Continue. Other account-service refusals use `fed_companion_refused`
with a `detail.reason` when the service supplied one.

Once the app is enrolled, it can use `added: true` in the stamped-app form of
`callosum.remote_pairing_batch_open` and in `callosum.approval_key_confirm`.
Both take `computer`, the target's full 32-hex fingerprint. In batch open,
`computer` is allowed only with `added: true`. `added` and `window_id` are
mutually exclusive, as are `added` and `confirm`. The two operations ask
nobody if the current pairing gives `one_app`, its caller is the stamped
Alfonso and names its live account app, and this computer allows the access
change and isn't Locked. A different app isn't accepted in place of its known
Alfonso. If the approval doesn't cover the call, it refuses with
`fed_operator_confirmation_stale`. If that pairing qualifies but the computer
isn't connected, it refuses with `fed_peer_unreachable` and
`detail.retryable: true`; wait for `callosum.devices_watch` to show the computer
connected before retrying. Without `added` or `window_id` the question is as
before.

#### One question for a computer and Alfonso

Before Alfonso on this computer can work with another computer, three things are
confirmed: that the two computers pair, that the other computer adds Alfonso
(`callosum.remote_pairing_batch_open`), and that Alfonso may answer the other
computer's confirmations (`callosum.approval_key_confirm`). With `app`, the
question of the pairing names all three, and the other two steps run on the same
yes.

`callosum.pairing_computer_confirm` accepts

```json
{"window_id": 4294967301, "match": true,
 "app": {"device_key": "<64 lowercase hex>", "approval_key": "<base64>"}}
```

`device_key` is Alfonso's static key. `approval_key` has the same form as in
[Confirming a desktop approval key](#confirming-a-desktop-approval-key); leave it
out if Alfonso isn't to answer the other computer's confirmations.

The question with an approval key is
`Pair this computer and Alfonso with "<name>" (key <4 hex> <4 hex>)? Alfonso can then use it and answer its confirmations. Only if both computers show the code <NNN NNN>.`
and without one
`Pair this computer and Alfonso with "<name>" (key <4 hex> <4 hex>)? Alfonso can then use it. Only if both computers show the code <NNN NNN>.`
With `allow_introductions: true` it is
`Pair this computer and Alfonso with "<name>" (key <4 hex> <4 hex>)? Alfonso can use it and answer its confirmations. "<name>" may add computers here sharing like it. Only if both show <NNN NNN>.`
and without an approval key `Alfonso can use it.` stands in the place of the longer
sentence.
For a replacement the question names the old pairing too, using the same
200-Unicode-scalar limit. One question has
no room for `allow_remote_pairing` as well, so that combination is always refused
with `fed_bad_request`.

Callosum checks `app` before it asks. A refusal doesn't use the window's answer
up: the pairing can still be confirmed, for example without `app`.

- `fed_not_authorized`: the request didn't come on a live route that the daemon
  stamped `operator_app: alfonso-desktop`. On Linux the daemon stamps only an
  Alfonso that it trusts and started itself; any other is refused here.
- `fed_bad_request`: `match` is `false`, a member is malformed, the approval key
  isn't one of the accepted forms, or `allow_remote_pairing` is `true`.
- `fed_not_account_device`, `fed_class_not_allowed`: as for
  `callosum.remote_pairing_batch_open`. `fed_not_enrolled`: as for
  `callosum.approval_key_confirm`.
- `fed_target_unavailable`: this account's devices couldn't be read.

Whether the other computer is connected, and whether it accepts this kind of
approval key, is known only after the pairing. The two steps check it then.

**The two steps.** After the watch reports `paired`, Alfonso sends
`callosum.remote_pairing_batch_open` (its `{device_key, request_id}` form) and
`callosum.approval_key_confirm`, each with the `window_id` of the pairing. They
then run without a question if the person's yes covers exactly the request:

- the same window, and still the pairing that this window created;
- the same `device_key`, on the same stamped route as the confirmation;
- for the approval key, also the same key bytes and the same computer.

The yes counts once for each of the two steps, for two minutes after the pairing
was saved. The time ends by the monotonic clock or by the system clock,
whichever is first. It ends early when Alfonso's route ends, when the two
computers are unpaired, paired again or one is removed, when Callosum restarts,
and when this computer's safety level changes. To notice that, Callosum reads
`config.safety_levels` just before the question and again for each step. If the
two replies differ in any way, or one can't be read within three seconds, the
yes doesn't count. If the first read fails, the question still names Alfonso and
the pairing goes ahead, but the two steps have to ask.

Only a yes in the system's own question is kept (`confirmed_with: "prompt"`),
and only in memory. An answer on a platform without a prompt (`"typed"`) covers
the pairing alone.

If the yes doesn't cover the request, the step refuses with
`fed_operator_confirmation_stale`. Nothing was asked, granted or sent. Repeat the
call without `window_id`, and the person is asked as usual; a step never asks by
itself when `window_id` is there. This is checked right after the route and the
form of the request. If the yes does cover it, every other refusal of the two
operations stays as it is. The yes is used up when the batch starts, or when the
approval key goes out to the other computer; a refusal by this computer before
that doesn't use it up. So send the approval key only after the other computer
added Alfonso: if that computer refuses the key, the yes is spent. In particular,
`fed_peer_unreachable` with `detail.retryable: true` means that the other computer
isn't connected yet: try again with the same `window_id`. After the two minutes
such a retry ends as `fed_operator_confirmation_stale`.

The audit rows of both steps carry `"confirmed_with": "pairing_question"` in
their detail.

`callosum.pairing_cancel` (mutate) takes `{"window_id": <integer>}` and replies
`{}` for a QR window or a computer window. An active window ends as expired:
a computer window's sessions get `bye {code:"fed_pairing_expired"}`, and a
pending QR session sends the phone the same. A window that already ended is
left as it is. An id that names neither kind receives `fed_pairing_not_found`.
Cancelling only narrows access, so it needs no prompt.

## Adding a computer from this one: `callosum.computer_add_open`, `computer_add_confirm`, `computer_add_decline`, `computer_add_read`, `computer_add_watch`, `computer_add_take_back`

A new computer shows a code, and the person enters it here. This computer is then the
approving device of [add-computer-wire](add-computer-wire.md): it runs the exchange,
approves at the account service, pairs with the new computer and introduces it to the
computers that the question named. A program shows the pages and asks for the steps. It
keeps nothing: it can be closed at any moment, and `computer_add_read` tells it later where
everything stands. The capability `computer-add/v1` in `capabilities.provides` says that
these operations are there, and `offered` whether the account may use them. With
`computer-add-quiet-watch/v1` (from version 0.1.21 on) a program can hold
`computer_add_watch` for as long as it runs: this computer then takes `offered` and the
news of other devices' additions from its connection to the account service. Until the first
connection after a start, `offered` is what the service said last (from version 0.1.28 on;
before, it was `false`). An older version asks the service every 15 seconds for as long as somebody watches, so there hold
the watch only while a page shows it.

The new computer's own page doesn't come from here. `ck account login --pair --json --new`
shows the code there and `ck account devices accept --json` is its "Continue".

Direct callers only (Alfonso on this computer, `ck`), never federated.

**`callosum.computer_add_open`** (mutate) takes `{"code": "<text>"}`, exactly what the person
typed or pasted: twelve digits with any spaces and hyphens, or the text of the QR code. It
looks the request up, runs the exchange as far as the question and replies with the row
below in the step `asking`. That takes up to 40 seconds. It uses the code up, whatever comes
of it, so a program never repeats it by itself. The same code again while its row stands
returns that row. Another code ends a row that is still `asking`, with a no to that
computer. In the steps `deciding` and `approving` it's refused as `busy`.

**`callosum.computer_add_confirm`** (mutate) takes what the person saw:
`{"request": "<ULID>", "network": "same" | "other", "computers": ["<32 hex>", …], "replaces": "<32 hex>"}`,
`replaces` only if the row has it. `computers` are the fingerprints of all rows in
`computers`, in any order. If something differs by now, it's refused as `changed` with the
new row in `detail.add`, and nobody is asked. Otherwise the daemon asks once, with the kind
`enrollment`:
`Add "<name>"? It can use your sign-ins and keys, and works with this computer and <n> others.`
With no others it ends the first sentence about access after `this computer`; with one it says
`and one other`.
From another network it adds `It isn't on your network, so it has to wait ten minutes.`, and with
`replaces` `It replaces "<old name>".` That one yes covers the account, this computer and the
others; no signature asks again. The reply is the row in the step `deciding` or a later one, as
soon as the person said yes. The same request again returns the row and asks nobody.

**`callosum.computer_add_decline`** (mutate) takes `{"request"}` and replies `{}`. It's the no,
and a closed page counts as one. A row that nobody answers declines by itself when
`ends_at_ms` is reached.

**`callosum.computer_add_read`** (query) and **`callosum.computer_add_watch`** (watch) reply
`{"offered": <boolean>, "adds": [<row>, …]}`, the newest first: what isn't over, and what ended
within the last hour. Additions that another device of the account approved are listed as well.
One whose computer joined stays as long as the account service lists it, which is seven days,
with `can_take_back: false`, so that an app can tell somebody who was away. One that ended
otherwise stays for an hour after this computer saw it end. The watch sends the reply at once
and again after each change.

```json
{
  "request": "01J…",
  "step": "added",
  "fingerprint": "<32 hex>",
  "name": "Test Mac",
  "platform": "macos",
  "in_account": false,
  "approved_by": {"name": "mac-studio", "this_computer": true},
  "network": {"kind": "other", "city": "Frankfurt am Main", "country": "DE"},
  "ends_at_ms": 1798740799000,
  "approved_at_ms": 1798740799000,
  "works_at_ms": 1798741399000,
  "can_take_back": true,
  "waiting_there": true,
  "computers": [
    {"fingerprint": "<32 hex>", "name": "server", "connected": true, "introduction": "accepted", "link": "waiting"}
  ],
  "replaces": {"fingerprint": "<32 hex>", "name": "Test Mac"}
}
```

| Member | |
|---|---|
| `step` | `asking`: the question stands. `deciding`: the yes is on its way to the new computer. `approving`: the new computer has stored it, and the account service is being told; this goes on across restarts. `added`: it's in the account or may join. `taking_back`, `taken_back`. `failed`, with `reason` |
| `fingerprint` | the new computer, as the device list names it. Use this to open its removal: its `name` is the new computer's own choice |
| `in_account` | `true` if it's a computer of this account already that only gets connected |
| `network` | `kind` is `same` or `other`. `city` and `country` are the service's guess and can be missing |
| `ends_at_ms` | only in `asking`: until then the question can be answered |
| `approved_at_ms` | from `approving` on: when somebody said yes |
| `works_at_ms` | from `approving` on: when it may start. In the past or missing means at once |
| `can_take_back` | `true` until it has joined. After that it's removed like any computer |
| `waiting_there` | `true` while it's in the account and has never connected: somebody still has to press "Continue" on it. For an addition by another device, only once it's paired with this computer |
| `computers` | the computers that get connected with it, without this one or the entry being replaced. In `asking` they are all that this computer can introduce now |
| `introduction` | `accepted` if that computer lets this one introduce others, `asks_there` if it asks its own person first, missing if it isn't known |
| `link` | from `added` on: `waiting`, `connected`, `asks_there`, `refused` with `reason`, or `needs_update` if that computer is too old to be introduced |
| `replaces` | the earlier entry of the same computer that ends with it |

Rows of other devices' additions have no `computers` and no `replaces`. New steps, members and
reasons may come; a reader shows an unknown step as "in progress" and an unknown reason with
the row's `message`.

**`callosum.computer_add_take_back`** (mutate) takes `{"request"}` and replies with the row in
`taking_back` or `taken_back`. It works for additions of other devices, too. It asks nobody,
because it only takes access away. This computer ends what it stored at once and tells the
service until that has answered. When the computer has joined meanwhile, the reply is
`already_joined`, and the ordinary removal applies.

**Refusals.** The code is `fed_computer_add_refused` with `detail.reason`, except for malformed
params (`fed_bad_request`), another caller (`fed_not_authorized`), a start in progress
(`fed_not_ready`), a no or a missing confirmation (`fed_operator_confirmation_refused`, the row
stays `asking`) and the safety level (`fed_operator_app_only`). `detail.retry_after_s` is there
when a time is known, and `detail.causes` as everywhere.

| `reason` | |
|---|---|
| `code_unreadable` | not twelve digits and no such QR text. Nothing was used up |
| `wrong_code` | the digits didn't match. The new computer shows new ones |
| `too_many_codes` | ten runs without a result in an hour or thirty in a day |
| `no_answer` | the new computer didn't answer in time |
| `update_here`, `update_there` | the two versions don't fit, and which of them is older |
| `in_other_account` | the new computer belongs to another account |
| `this_computer` | the code is this computer's own |
| `not_enrolled`, `not_offered` | this computer isn't in an account; the account can't use this yet |
| `not_connected` | the account service can't be reached |
| `busy` | another addition is at `deciding` or `approving` |
| `changed` | see `computer_add_confirm` |
| `over` | there's no such row any more, or it's past that step |
| `already_joined` | see `computer_add_take_back` |
| the account service's code | `add_not_found`, `enroll_limit`, `key_limit`, `account_deletion_pending`, `approval_unavailable`, `add_limit`, `enrolled_elsewhere`, `enroll_conflict`, `key_retired`, `rate_limited` and others, as it sends them |

A `failed` row's `reason` is one of these, or `declined` (no here), `not_stored` (no receipt within
60 seconds, or it said that it couldn't store it), `interrupted` (this computer restarted before the
receipt) or `ended` (the approval ended before it joined, for example because the approving
device was removed). In all of them the new computer has no access.

## Local remote pairing

These operations require a direct caller. They drive the computer roles in
fed-wire §3.10 (`fed-wire.md`): the target computer (T) and the computer (C)
already paired with it that supplies the second screen. They cannot start the
new device's side of the ceremony.

- `callosum.remote_pairing_candidates_read {}` replies with `{"devices":[…]}`.
  Each signed account device eligible as a phone or desktop app lists
  `fingerprint`, `short_fingerprint`, `name`, `platform` and `class`. The
  computer pairing candidate query is separate and does not list them.
- `callosum.remote_pairing_open {target, device, class}` takes full lowercase
  32-hex fingerprints and a `phone` or `app` class. It requires the current
  verified computer pairing to T on an ordinary session with `remote-pair-v1`.
  It replies `{"attempt_id":"…"}` once the open is queued. The random 32-hex
  attempt id is local; the wire window id and generation are not exposed.
- `callosum.remote_pairing_watch {}` streams `idle` when no attempt exists, then
  states `open`, `connecting`, `code`, `cancelling`, and a terminal `granted`, `declined`,
  `expired`, `failed` or `result_unknown`. Non-idle states carry `attempt_id`. `code` carries the
  grouped six-digit `code` and `confirm_by_ms`. A refusal can include `reason`
  and, at the hourly limit, `retry_after_s`. A terminal state ends the watch.
  After T opened its window, a cancel (the operator's or the attempt's
  deadline) is settled only by T's final result, since T may have granted the
  device just before. If that result does not arrive within 30 seconds of the
  cancel, the attempt ends `result_unknown`: the
  outcome on T is not known here, so the person should check the device's
  status. It is never a failure, and it frees the attempt for a new one.
  The optional `attempt_id` (`{"attempt_id":"…"}`) names one attempt: the
  watch then streams only that attempt's states, without `idle`, and ends with
  its terminal state even when a newer attempt replaced it first. Callosum
  keeps the terminal states of the last 8 attempts for 10 minutes; an attempt
  id that is neither current nor kept gives `fed_pairing_expired`. Without
  `attempt_id` the watch follows whichever attempt is current, as before.
- `callosum.remote_pairing_confirm {attempt_id, decision}` takes `confirm` or
  `decline`. Confirm raises the local enrollment prompt. A prompt that would
  exceed the daemon's 200-scalar limit has its names shortened with an
  ellipsis, the longest first; its key, code and access description stay
  whole. For a phone, the question is
  `Pair "<device>" (<platform>, key <8 hex>) with "<target>"? Only if "<device>" shows <NNN NNN>. It gets standard phone access. Sign-ins and keys need a confirmation there.`
  For an app, the final two sentences are `It gets standard desktop app access. Sign-ins and keys may need a confirmation there.`
  Typed confirmation
  uses the explicit `decision: "confirm"` only when the daemon reports that
  the platform does not support the prompt. Cancellation, timeout or
  loss of the prompt declines the attempt and replies
  `fed_operator_confirmation_refused` with the
  [reason](#why-a-confirmation-is-missing), also for a backoff, because the
  attempt has ended. An obsolete attempt id gives
  `fed_pairing_expired`. An accepted answer replies `{}`. At the Locked
  safety level the daemon refuses without prompting
  (`operator_presence_unavailable` with reason `app_only`); that refusal is
  `fed_operator_app_only`:
  `This computer's safety level allows this change only from the Alfonso app.`
- `callosum.remote_pairing_cancel {attempt_id}` cancels the named current
  attempt and replies `{}`. An obsolete attempt id gives `fed_pairing_expired`.
- `callosum.remote_pairing_permission_set {fingerprint, phone, app, computer?}` sets T's
  permission for the paired computer. All switches are booleans. A missing
  `computer` leaves that one unchanged. Enabling
  any of them requires local enrollment confirmation; disabling alone does not. The
  question names what is newly allowed, and then what follows from it:
  `May "<name>" (key <4 hex> <4 hex>) add new desktop apps and computers to this computer? Desktop apps can then confirm things here, and computers share like ones you pair by hand.`
  Beside computers, the second sentence names only the kinds of device that are new.
  Without new computers it is `They can then confirm things here.`, and with new
  computers alone `Computers then share like ones you pair by hand.` A long name is shortened with an ellipsis. For a computer without a name the
  question is
  `May the computer with key <8 hex> confirm new <phones and desktop apps|phones|desktop apps> for this computer? They can then confirm things here.`
  When `computer` is turned on too, it is
  `May the computer with key <8 hex> confirm new <phones and desktop apps|phones|desktop apps> here? They can then confirm here. May it also add other computers? They share like one you pair by hand. One yes allows both.`
  For `computer` alone, it is
  `May the computer with key <8 hex> add other computers here? They share like one you pair by hand.` A
  missing confirmation, here and for `callosum.vault_hold_clear`, is refused as in
  [Why a confirmation is missing](#why-a-confirmation-is-missing). A
  Locked-level refusal (`operator_presence_unavailable` with reason `app_only`)
  is `fed_operator_app_only`:
  `This computer's safety level allows this change only from the Alfonso app.`
  On a platform without the prompt, the explicit `true` enabling a previously
  off class is the typed confirmation.
  Success replies `{}`. The permission defaults off and does not survive a
  re-pair. `callosum.pairing_computer_confirm` can also opt in locally with
  the optional `allow_remote_pairing: true`, granting phones and apps at pairing,
  and `allow_introductions: true`, granting computers;
  see [What `allow_remote_pairing` allows](#what-allow_remote_pairing-allows).
- `callosum.vault_hold_clear {fingerprint, clear}` requires `clear: true` and
  enrollment confirmation on the target computer, then clears the named
  phone or app's hold and replies `{}`. The question is
  `Allow "<name>" (key <4 hex> <4 hex>) to use sign-ins and keys here?`, or for a device
  without a name
  `Allow the device with key <8 hex> to use sign-ins and keys here?`. A Locked-level refusal
  (`operator_presence_unavailable` with reason `app_only`) is
  `fed_operator_app_only`:
  `This computer's safety level allows this change only from the Alfonso app.` If the target reports the platform does not
  support the prompt, `clear: true` is the typed confirmation. A remotely
  paired phone or app starts held, except for the first app after a pairing that
  [allowed it](#what-allow_remote_pairing-allows); a QR-paired device does not. While held, the vault
  actions are omitted from its catalog and refuse with `fed_not_exposed`, carrying
  `detail: {"reason": "vault_hold"}` when this computer read the hold as set (older
  computers send no `detail`, so callers must not require it).

T chooses the initial permission group from its stored `phone` or `app`
assignment, if any, set with `ck callosum remote-pair set-profile`. With no
assignment the new device gets only its eligible declared operations, subject
to its device-access switches. An assignment adds the group's operations to
those declarations. If the assignment or its contents changed since open,
the grant is refused and the person can retry. A device that is still paired with
T keeps its group and its device-access switches instead, because this pairing asks
nobody on T. The permission for C to confirm
this class is required whether or not T has an assignment. The T device
inventory and watch mark held phones and apps with `vault_held: true`; computer
rows with remote pairing activity list `remote_pairing.confirm_classes` and
`remote_pairing.confirmed_devices` (fingerprints). `confirm_classes` contains
`phone`, `app` and `computer` as far as they're allowed. Computers that came
through another one aren't in `confirmed_devices`; their own row names it in
`introduced_by`.

### Introducing two computers: `callosum.introduce`

`callosum.introduce {"left": "<32 hex>", "right": "<32 hex>"}` (mutate, direct
callers, never federated) introduces two computers that are paired with this one to
each other, so that they pair without a code (fed-wire §3.12). `left` and `right`
are their fingerprints, in any order. One operator confirmation of kind
`enrollment` names both:
`Pair "<name>" and "<name>" with each other? This computer then vouches for each of them. They share like computers you pair by hand.`
Long names are shortened with an ellipsis.

The reply is `{"introduction_id": "<32 hex>", "state": "waiting"}`, as soon as the
introduction is stored. How it goes on is in `missing_links` of
`callosum.devices_read` and `callosum.devices_watch`; the pair leaves that list
when both are paired. If an introduction of the two runs already, the reply is that
one, and nobody is asked.

| Refusal | When |
| --- | --- |
| `fed_bad_request` | The params are malformed, or name one computer twice |
| `fed_not_paired` | One of them isn't a computer that is paired here now |
| `fed_pair_again` with `detail.fingerprint` | This computer's pairing with that one is too old to say which computer it is. Unpair it and pair it again first |
| `fed_operator_confirmation_refused` | The person said no, or [couldn't be asked](#why-a-confirmation-is-missing). Nothing changed |
| `fed_operator_app_only` | This computer's safety level allows it only from the Alfonso app |

After a pairing by code this computer introduces the new one to its other computers
by itself, without this operation.

`callosum.introduce_ask` isn't for other modules. With it Callosum asks the person at
a computer to which another one was introduced. Only `reserved:callosum` may call it:
the service asks questions only on behalf of a caller's route, so Callosum opens
one to itself. Its params name the introduction, and the question is made from the
store: `Pair "<this computer>" with "<name>" (key <4 hex> <4 hex>)? "<name>" vouches for it. The new one shares like one you pair by hand, and may bring its own Alfonso.`
For a computer that a phone allowed, the second sentence is `"<phone>" allowed it.`
The service asks at this computer and on every paired device that may answer, except
those that the introducing computer itself added here (`confirmed_devices` in
`callosum.devices_read`) or for whose approval key it vouched: with a permission for apps
or phones it could otherwise say yes to its own introductions. They don't get the question
when they connect later either, and no alert. If no other device can answer, the question is
asked at this computer only, or it waits as if there were no device.

When a computer was paired that way, Callosum posts the notice
`<name> is now paired with this computer, through <name>.` on it, with the key
`introduced:<fingerprint>`. Each of the two computers does so, so that every computer
tells when one was added. Only the newer one of the two leaves the notice out, if it was
itself paired by code with the introducer less than ten minutes before. It takes itself
for the newer one if the introducer had the other computer already at that pairing and it
joined the account after the other one. If it can't tell, it posts the notice.

### How the CortexKit service checks a device's approval

These are local control messages on the connection the service opened for
Connected Devices, never operations a peer can call. The service advertises
`approver.take_over`. Only then does Connected Devices send the following
messages and extra fields. `approver.keys/v1` in Connected Devices' `control_ops`
means that it can supply the proof of a yes. It does not say that the service
has begun enforcing the check.

On each registration, `approver.take_over` names this computer's static public
key and the main approval keys of its paired devices and local app. A failed
read sends nothing, not an empty list. The service accepts the initial list
once. Its answer names the current keys and any unfilled places for new keys,
so `approver.end` can catch up on removals. A pending notice names the devices
taken over. Connected Devices posts it with the same client id on each retry
and sends `approver.announced` after the post succeeds.

A direct pairing confirmation names the static device key in `approver_pairing`;
local app enrollment names the key digest in `approver_key`. A new key is
offered with `approver.offer` during live registration or a live vouch, never
by replaying a stored row. A tap key is never offered. The service can answer
`waits`: a locally verified yes still goes to the service for its decision.

When you add a computer with a code, `approver.place` makes room for the first
approval key of the computer or phone that added it. That computer can also
vouch for one app; `added_by` names the computer that vouched for the app's key.

For a settings approval, a device confirmation, an any-device confirmation
or a full review, `proof` beside a yes contains `statement` and `signature`
(the exact verified bytes, base64url without padding) and `key` (SHA-256 of
the registered public key bytes, lowercase hex). A no carries no proof.
When a service asks for `fresh_answer: true` after rejecting a settings proof,
Connected Devices asks again instead of recovering the earlier answer.

### Confirming a desktop approval key

`callosum.approval_key_confirm` is local only. An Alfonso Desktop instance D on
computer A calls it on its daemon-stamped `operator_app: alfonso-desktop`
route to confirm a key for computer B. Required `params` are `computer`
(B's 32-hex fingerprint), `device_key` (D's 64-hex static public key), and
`approval_key` (standard base64 of either the 65-byte uncompressed SEC1 P-256
key or the canonical RSA-2048 SPKI DER key Windows Hello uses). The RSA form
uses `rsaEncryption` with explicit NULL parameters, a 2048-bit modulus with
its top bit set and public exponent 65537 (fed-wire.md §3.10). Only desktop
apps can register RSA keys; `consent_key_register` for phones stays P-256 only.
The optional `confirm` member is for retrying with typed confirmation. The
optional `window_id` runs the operation without a question on the person's yes to
the pairing with B in that window, or refuses with
`fed_operator_confirmation_stale`: see
[One question for a computer and Alfonso](#one-question-for-a-computer-and-alfonso).
Alternatively, `added: true` runs on the approval that paired this computer with
B: see [Each computer's own Alfonso after adding by code](#each-computers-own-alfonso-after-adding-by-code).
Sending more than one of `confirm`, `window_id`, and `added` is `fed_bad_request`.

Before prompting, A refuses an unstamped route (`fed_operator_app_only`), D
not being a live approved account device (`fed_not_enrolled`), B not being a
current verified computer (`fed_not_paired`), no live session with
`approval-key-v1` (`fed_peer_unreachable`, retryable), an invalid key or
request (`fed_bad_request`), or another confirmation already open for D
(`fed_busy`). With an RSA key, A also refuses before prompting if the live
approval-key session did not negotiate `approval-key-rsa-v1`. It returns
`fed_approval_key_refused` with `detail.reason: "key_type_unsupported"`; the
desktop tells the person to update Connected Devices on B. The system summary
names B, falling back to its short fingerprint
when the name is empty, over 64 characters, or contains a quote or control
character. A missing confirmation is refused as in [Why a confirmation is
missing](#why-a-confirmation-is-missing).

If the platform requires typed confirmation, A returns
`fed_operator_typed_confirmation_required` with `detail.summary` and
`detail.confirm`. After the person accepts the summary, retry with the same
params and the token as `confirm`. The token expires after two minutes and
is single use, bound to the stamped route, D and B's static keys, B's current
pairing generation, and the approval-key bytes.

After confirmation, A vouches for the key over the live session (fed-wire.md
§3.10). Success has the same `state`, `fingerprint`, `computer`,
`device_fingerprint` and `pairing_id` members as `consent_key_register`, with
B's static key and D's pairing on B. The fingerprint is SHA-256 of the decoded
SEC1 or DER bytes, as 64 lowercase hex. `fed_approval_key_refused` relays B's
`detail.reason` (`not_allowed`, `not_paired` or `bad_key`). `not_allowed` means that B
doesn't let A add apps, or that D has a key there already and A neither added D nor
vouched for that key (fed-wire.md §3.10). If no result arrives
within 30 seconds, A returns `fed_outcome_unknown`; read
`callosum.consent_key_status` on B before retrying. See the production samples
in `test-vectors/desktop-approver-v1.1/` (P-256) and
`test-vectors/desktop-approver-v2/` (RSA).

### This computer's desktop approval key

These operations are local only and require the current daemon-stamped
`operator_app: alfonso-desktop` route. An unstamped route, even a direct caller,
receives `fed_operator_app_only`.

- `callosum.local_approval_key_register {public_key_b64url}` accepts the same
  65-byte uncompressed P-256 or 294-byte canonical RSA-2048 form as the desktop
  vouch, encoded here as unpadded base64url. A first key or replacement uses the
  computer's `operator.confirm` with kind `enrollment`. A missing confirmation is
  refused as in [Why a confirmation is missing](#why-a-confirmation-is-missing);
  that or cancellation leaves the key unchanged. An identical key returns success without prompting
  or changing the registration time. Replacing the key records a removal for
  the old fingerprint. Success is the registered status below, without `computer`.
- `callosum.local_approval_key_status {}` returns
  `{"registered":false,"computer":"<64 lowercase hex>"}` or
  `{"registered":true,"fingerprint":"<64 lowercase hex>","registered_at_ms":<Unix ms>,"computer":"<64 lowercase hex>"}`.
  The fingerprint is SHA-256 of the decoded key bytes, and `computer` is this
  computer's static public key. Use them as `local_key_fingerprint` and
  `computer` when signing a local settings answer. A reply without `computer`
  comes from an older version, which can't be signed for. No prompt runs.
- `callosum.local_approval_key_standing {}` reads whether the service counts
  this desktop's approval key. It uses the reply and app rules of the paired
  `callosum.approval_key_standing` query (fed-wire.md §8.3). It never prompts and
  has the same refusals as the local approval-key status read.
- `callosum.local_approval_key_remove {}` returns `{"removed":true}` if it deleted
  the key and recorded its removal, or `{"removed":false}` if it was absent.
  No prompt runs.

On platforms without an operator prompt, registration uses the same typed
confirmation as the desktop vouch. After showing `detail.summary` to the person
and getting their approval, retry with the same `public_key_b64url` and
`detail.confirm` as the `confirm` parameter. The token is single use and expires
after two minutes. It binds the stamped route, the requested key and the
registration being changed. A stale confirmation does not change the key.
See `test-vectors/local-approval-key-v1/` for samples, `local-approval-key-v1.3/`
for the confirmation outcomes, and `local-approval-key-v1.2/` for the status.
The wording of a prompt is not part of the contract: these sets, and the
`desktop-approver` ones, still call the app "Alfonso Desktop", its name when they
were recorded. An app shows the text that arrives.

### An approval key that the vault keeps

Some computers have no key store that asks a person before it signs, for example
Linux without a keyring. There the vault makes the approval key, keeps it and
asks at every signature. It registers the key with these two operations. They
are local only and accept only the daemon-stamped `reserved:claustrum`
principal; every other caller receives `fed_not_authorized`. Neither asks the
person. The question of `callosum.local_approval_key_register` is there because
Callosum can't see how the desktop app's key is guarded; here the vault guards
it.

- `callosum.vault_approval_key_register {public_key_b64url}` accepts only a
  65-byte uncompressed P-256 point, as unpadded base64url. Success is
  `{"registered":true,"fingerprint":"<64 lowercase hex>","registered_at_ms":<Unix ms>}`.
  The same key again returns the same reply and changes nothing, so a lost reply
  is repaired by a repeat. It never replaces another key: that is refused with
  `fed_approval_key_exists` and `detail {"fingerprint":"…"}`, the registered key.
- `callosum.vault_approval_key_remove {fingerprint}` removes the key only if the
  registered one has this fingerprint, and records the removal. It returns
  `{"removed":true}` or `{"removed":false}`.

A malformed key or fingerprint, or another member, is `fed_bad_request`.
`fed_not_ready` and `fed_target_unavailable` are temporary.

From then on it is this computer's desktop approval key like any other:
`callosum.local_approval_key_status` names it, `self_app` carries it with
`approval_key_source: "self"`, and `callosum.local_approval_key_register`
replaces it after a confirmation. No reply says that the vault keeps it. The
desktop app compares the fingerprint with its own key and with the vault's. See
`test-vectors/vault-approval-key-v1/`.

### A yes in Alfonso on another computer

When computers are paired and the receiving computer lets the other add apps,
what the person allows in the other computer's Alfonso for both computers can
count here, without pairing that Alfonso as an app here. This covers signed
grants, removals and shared settings only. It never lets that Alfonso answer a
settings card, a "Verify it's you" request, or a review here. The app still needs
its own pairing and key to answer. Neither its key nor an answer route is offered
to Approvals through `approver.*` merely because its computer is paired.

While a key counts this way, the corresponding computer's row of
`callosum.devices_read` and `callosum.devices_watch` has
`"own_app":{"approval_key_fingerprint":"<64 lowercase hex>","since_ms":0}`.
`since_ms` is when this binding starts to count for records. It can be zero; a
key that returns after no binding was left starts after its last removal. When
the computer unpairs, leaves the account, loses permission to add apps, or
withdraws its key, the member is absent.
As with a removed phone, permissions that a guard or the vault already accepted
stay until someone revokes them. Grants that were not yet accepted are refused;
removals and denies still count.

The question when setting a new key in Alfonso on a computer that is paired with
other computers is: “Let Alfonso use a new approval key? What you allow with it
can count on your other computers, too. You can switch that off on each of them.” Without another paired computer, the existing question
stays. See [production samples](../test-vectors/own-app-key-v1/README.md).

### A second key that signs without asking

A lasting everyday permission counts on all of a person's computers, and a
device signs it once. The approval key ("first key") asks for Face ID or the like
at every signature, which is too much for that. So a device that has a first key
can register one more, which signs without asking. The first key signs for it
once, and that signature is the person's yes: none of these operations asks. The
second key signs the same statement, which shows that the device has it: a device
can know the public key of another one, but must not be able to register it.

Connected Devices itself accepts the first key alone: for settings answers, for
confirmations (`callosum.presence_answer`) and for everything else that needs an
approval key. The second key goes only to guards that ask for it
([Second keys in the key book](#second-keys-in-the-key-book)), and they decide
what it is enough for. A key that is or was a first key here, of any device,
never becomes a second one (`tap_key_invalid`), and a key that is or was a second
key here never becomes a first one: each registration of an approval key refuses
it as a malformed key.

**The statement.** RFC 8785 canonical JSON with exactly these three string
members:

```json
{"approval_key_fingerprint":"<64 lowercase hex>","tap_public_key_b64url":"<unpadded base64url of 65 bytes>","v":"ck-tap-key/v1"}
```

- `approval_key_fingerprint` is SHA-256 of the first key's registered bytes.
- `tap_public_key_b64url` is an uncompressed P-256 point, also where the first
  key is an RSA key. It must not be the first key.
- The first key signs the exact bytes, in the form that it uses for settings
  answers: ASN.1 DER for P-256, 256 bytes of PKCS#1 v1.5 for RSA, both with
  SHA-256. That is `signature`.
- The second key signs the same bytes, always as ASN.1 DER ECDSA P-256 with
  SHA-256. That is `tap_key_signature`. Every device sends it, an Android phone,
  too, beside its `chain`.

It names no computer, no pairing and no date. The device keeps the statement and
both signatures and sends the same three to every computer, also to one that is
paired later. A new first key needs a new statement.

- `callosum.tap_key_register {statement, signature, tap_key_signature}` (change),
  from an Android phone also with `chain`, replies
  `{state, fingerprint, computer, device_fingerprint, pairing_id}`. `state` is
  `registered`, `already_registered` or `replaced`.
- `callosum.tap_key_status {}` (read) replies with the same members. `state` is
  `registered`, or `none` without `fingerprint`.
- `callosum.local_tap_key_register {statement, signature, tap_key_signature}` (change) replies
  `{"registered":true,"fingerprint":"<64 lowercase hex>","registered_at_ms":<Unix ms>}`.
- `callosum.local_tap_key_status {}` (read) replies `{"registered":false}` or the
  reply above.

A paired phone or app calls the first two over its own session, with the caller
rule of `callosum.consent_key_status`. Alfonso on this computer calls the local
ones on the route with the daemon's `operator_app: alfonso-desktop` stamp.
`statement`, `signature` and `tap_key_signature` are required, as unpadded
base64url. `fingerprint` is SHA-256 of the second key's 65 bytes. The other
three members are those of `callosum.consent_key_status`. A device sees in its catalog whether a computer has the
operations.

The same key again answers `already_registered` and changes nothing. Another key
replaces the one before. The first key stays as it is, and nobody is notified.

**Android.** A phone whose first key was registered with a `chain` sends one for
the second key, too, in the same form and under the same rules (fed-wire.md §8.3)
with two differences. The hardware's own list must say that using the key asks
nobody (`noAuthRequired`). The attestation challenge is
`SHA-256("cktap-attest-v1" || k)`, where `k` is the phone's connection key as for
the first key, so neither chain passes for the other. From every other device a
`chain` is malformed.

| `code` | Meaning |
| --- | --- |
| `tap_key_invalid` | A malformed statement or `chain`, a missing or malformed `signature` or `tap_key_signature`, a member that the call doesn't know, or a key that is or was a first key of any device on this computer. |
| `tap_key_refused` | `detail.reason` says why: `no_approval_key` (this computer holds no first key for this device now), `other_approval_key` (the statement names another one), `signature` (the first key didn't sign the statement) or `tap_key_signature` (the second key didn't). |
| `tap_key_unavailable` | The store couldn't be read, or the session's pairing is no longer the current one. Try again. |
| `attestation_required`, `attestation_refused`, `attestation_unavailable` | Android only, as for `callosum.consent_key_register`. The reason `person_check` means here that the key does ask the person, or that the hardware doesn't vouch for the opposite. |

The local operations have the first three with the prefix `fed_`, and answer
`fed_operator_app_only` on any other route. No refusal changes a registered key.

The second key ends with the first one, in the same transaction: when that is
removed or replaced, when the device is unpaired, paired again or removed from
the account, and when the proof of an Android phone is withdrawn. If Google
withdraws a certificate of the second key's own chain, that key ends alone. No
operation removes it alone. Samples from the production code are in
`test-vectors/tap-key-v1/`.

### Local batch management on C

These three operations are local only, never federated. They use the closed
encoding in fed-wire §3.10, **Confirming several computers at once**. The D
operations `remote_pairing_offer_*` are separate; being a direct caller does
not admit a caller as D.

- `callosum.remote_pairing_batch_open` (mutate) takes exactly one of two
  shapes. `{device_key, request_id}` is for the local trusted desktop app
  on its daemon-stamped `operator_app: alfonso-desktop` route. `device_key`
   is the app's static key; `request_id` is its fresh one-use 32-lowercase-hex
   id. `{device}` is for a direct caller or the trusted app operating C; it
   selects an already paired D by its full 32-lowercase-hex fingerprint.
   On platforms without a system prompt, the paired-device request first
   refuses with `fed_operator_typed_confirmation_required` and detail
   `{summary, confirm}`. Show `summary` to the person; after typed approval,
   retry with `{device, confirm}`. The 32-lowercase-hex token is single-use,
   expires after two minutes, and binds the exact device, class and frozen
   targets. An expired, reused or changed binding refuses with
   `fed_operator_confirmation_stale`. The stamped shape cannot use a token.
   The stamped shape accepts an optional `window_id`, the window of a computer
   pairing that this app was part of. The batch then has that one computer as
   its only target, whatever else is connected, and starts without a question on
   the person's yes to that pairing: see
   [One question for a computer and Alfonso](#one-question-for-a-computer-and-alfonso).
   Alternatively, the stamped shape takes `added: true` with `computer` as its
   sole target: see [Each computer's own Alfonso after adding by code](#each-computers-own-alfonso-after-adding-by-code).
   Neither shape takes a class, target list or prompt text.
   The question names only the computers that take part. Before it, show the
   person which ones don't: the paired computers that aren't connected, and
   those with `batch_left_out` in `callosum.devices_read`.
   C builds the system prompt and typed `summary` from its own records, with
   display-safe names:
   `Give <phone|desktop app> "<D name>" (key <8 hex>) standard access to: "<T name>", "<T name>" and "<T name>"? Each still has to confirm sign-ins and keys.`
   For a desktop app, the last sentence is `Each may still have to confirm sign-ins
   and keys.`, because a target may have allowed them when it paired with C.
   With no targets, the question is `Give <phone|desktop app> "<D name>" (key <8 hex>) standard access? None of your computers is available right now.`
   A target's name is followed by `(<8 hex>)` of its key only if another target has the
   same name, ignoring case. A name that isn't display-safe or contains a quote
   is replaced by the first 8 hex digits of its key. The text is for people and
    can change; `test-vectors/remote-pairing-batch-v1` shows an earlier one.
    If the summary exceeds 200 Unicode scalars, C requires a full review
    (`operator.confirm.review/v1`) instead of a system prompt or typed approval.
    Before asking, C checks that Alfonso can show a review on this computer or
    a paired device. The review title and summary are identical:
    `Give <phone|desktop app> "<D name>" (key <8 hex>) standard access to <N> computers? Each still has to confirm sign-ins and keys.`
    with the same change for a desktop app.
    The **Device** section gives D's name, system and short key. The **Computers**
    section lists every frozen target in order, applying the same rules for unsafe
    or quoted names as the prompt, with a short key beside every name.
    Once requested, a review refusal, expiry or lost reply ends the batch as
    declined. If the batch or the calling route ends first, C withdraws the review.
    The reply follows the prompt or review answer, including the person's own
    decline. If the person wasn't asked or didn't answer, the batch ends as declined
    too, but the call refuses with the reason (see the table below), and a new
    call can start another batch. The reply has
  `{batch_id, device, targets}`; `device` is `{fingerprint, name, class}`
   and each frozen target is `{target_key, name, short_fp}`. The stamped
   shape's reply additionally has `request_id` (echoed), `capability` and
   `confirmer_key` (C's static key); the `{device}` reply has none of these.
   The confirming computer holds at most 32 batches in total, counting live
   batches and ended batches still retained for watches. At capacity, a new
   batch is refused with `fed_pairing_busy` before prompting; no batch is evicted.
    A batch whose prompt or review was declined is observable on the local watch
   but not offered to D. After an offer, D can exclude a target with reason
   `declined`; if D accepts no targets, both watches end with outcome `declined`.
- `callosum.remote_pairing_batch_watch` takes `{batch_id}` and streams C's
  watch objects defined in fed-wire §3.10, ending on `ended` with one result
  per target. It never includes a child window id, generation or verdict.
- `callosum.remote_pairing_batch_cancel` (mutate) takes `{batch_id}` and
  replies `{}`. It ends the batch as `cancelled` if live and cancels open,
  unconfirmed children. It does not undo grants or change an ended batch.
  This operation needs no prompt.

All three refuse invalid params with `fed_bad_request`, or an ineligible
route with `fed_not_authorized`. The confirming computer refuses reuse of a
local `request_id` while its batch is live or retained. Watch and cancel
require a direct or stamped trusted-app route and refuse an unknown batch id
with `fed_pairing_not_found`. Open additionally refuses with exactly these codes:

| Code | Reason |
|---|---|
| `fed_not_account_device` | D's key does not identify a live, approved account device. |
| `fed_not_paired` | `{device}` does not identify a current verified pairing with D. |
| `fed_class_not_allowed` | D's record does not qualify as `app` on the stamped route, or D's paired class is neither `phone` nor `app`. |
| `fed_device_unavailable` | The selected paired D has no live pinned session. |
| `fed_limits_unsupported` | The pinned D↔C session did not negotiate `subscribe-v1`; refuse before showing the prompt. |
| `fed_pairing_busy` | D already has a single or batch attempt in progress, D's batch prompt cap is full, or the confirming computer holds 32 live or retained batches. |
| `fed_operator_typed_confirmation_required` | This platform needs the direct caller to obtain typed approval. |
| `fed_operator_app_only` | The Locked safety level allows approval only from the Alfonso app (`This computer's safety level allows this change only from the Alfonso app.`); the batch ends declined. |
| `fed_operator_confirmation_refused` | The confirmation is missing for another reason than the person's own decline. `detail.reason` is `setup_required`, `account_without_password`, `timed_out`, `busy`, `unavailable` or `connection_lost` ([Why a confirmation is missing](#why-a-confirmation-is-missing)); a failed full review has only the last two. The batch ends declined. |
| `fed_operator_confirmation_backoff` | The daemon didn't ask because of a recent decline (`detail.reason` `declined`, `retry_after_ms` if known). The batch ends declined. |
| `fed_operator_confirmation_stale` | The typed confirmation expired, was already used, or no longer matches the frozen selection; or, with `window_id`, the person's yes to that pairing doesn't cover this request. |
| `fed_peer_unreachable` | Only with `window_id`: the computer of that pairing isn't connected yet. `detail.retryable` is `true`, and the yes still counts. |
| `fed_prompt_too_long` | The text naming every target exceeds the 200 Unicode scalar prompt limit, and the daemon does not support full review or reports no viewer ready. No prompt or offer was sent. Open Alfonso on this computer or a paired device and try again, or pair one at a time. |

## Local target discovery: `callosum.push_targets_read`

Before each send, prefrontal requests
`{"method":"callosum.push_targets_read","params":{}}`. This local-only query
accepts only the daemon-stamped `reserved:prefrontal` caller; other callers
receive `fed_not_authorized`, and non-empty or non-object params receive
`fed_bad_request`. It is never federated, even when exposed.

The reply is `{"targets":[...],"complete":true}`, with targets ordered by
fingerprint. Each entry contains
`fingerprint` (32 lowercase hex), the phone's `name` as `callosum.devices_read`
shows it (or fingerprint when it has none), `device_class: "phone"`, and `target_x25519_pubkey_hex` (64
lowercase hex). Only effectively verified, non-tombstoned roster phones appear;
simulators, computers, unclassified, pending and revoked peers do not.

Each entry's `push` is the validated hosted reply returned by
`callosum.push_device_read` (`GET /v1/push/device/{target}` with the device
credential), embedded unchanged. A failed lookup instead supplies
`"error":{"code":"fed_target_unavailable","message":"could not read push device state"}`
on that entry without failing other targets. Callosum reloads the roster and
reads the hosted service on every call, with at most four concurrent lookups and the
same validation and timeout as `callosum.push_device_read`. A completed lookup frees
a slot immediately; the reply remains ordered by fingerprint. A discovery checks
one current device credential and uses that bearer for all its lookups. A missing
or invalid credential produces an error on each target without making hosted GETs.
Nothing is cached between discoveries.

After the hosted lookups, callosum checks the returned targets against the
current roster and tombstones again. It drops a target that no longer qualifies
and does not add phones newly paired during the lookup. If the removal state
of a candidate phone cannot be read in either pass, callosum leaves that phone
out and returns `"complete":false`. It does the same for a phone restored from a
backup that the account hasn't confirmed yet, because that phone can come back
without a new pairing. A suspended, pending, or removed phone, or one the service
says is no longer in the account, does not by itself make a list incomplete. A hosted lookup failure is an error on the phone's entry, not
an unreadable local removal state. An empty list still carries `complete`; it
can be empty because there are no candidates or because none could be cleared.
Only a complete list can establish that a missing phone is gone (§7.2, §7.3).

The transport key only names the target, not the sealing key (§2). Generated
discovery and refusal vectors are in `test-vectors/push-targets-v2/`. The
earlier set in `test-vectors/push-targets/` is unchanged.

## Local push device lookup: `callosum.push_device_read`

Prefrontal reads one target's hosted push state with
`{"method":"callosum.push_device_read","params":{"target_x25519_pubkey_hex":"<64 lowercase hex>"}}`.
Only the daemon-stamped `reserved:prefrontal` caller is served; every other or
missing caller receives `fed_not_authorized` before callosum contacts the
hosted service. A missing or malformed target receives `fed_bad_request`.
Callosum calls `GET /v1/push/device/{target}` (§3.1b) with this computer's
device credential and the profile's rendezvous URL, and returns the validated
reply body unchanged, including any unrecognized fields. A `ready` body must
have a usable 32-byte X25519 sealing key in hex and at least one route, each
with an `environment` and a non-empty `platform_token`. The environment is
the name of an issuer (§3.1): 1–32 of `a-z 0-9 _ -`, also one that this version
doesn't know. The other states carry neither a sealing key nor routes, and only the optional
reasons listed in §3.1b are allowed. The body is read with a 64 KiB maximum
and refused above it. Without a configured rendezvous reader the reply is
`fed_target_unavailable` with the message
`rendezvous push device read is unavailable`. A failed request or an invalid
reply returns `fed_target_unavailable` with the message
`could not read push device state`. If the service returns HTTP 401 and the
current device bearer has changed since the request, callosum retries the read
once with the replacement. The operation is never federated.

### Local management caller policy

These policies use the daemon-stamped route principal, never a principal
supplied in request JSON. A direct caller is a local client connected directly
to the subc daemon rather than a module, such as the `ck` terminal app, the
desktop app or a `ck` command. "Any local caller" also includes local modules;
the local management client reads the account this way. Every operation in this
table is local-only and never federated, even when a peer exposure list names
it.

| Operation | Local callers | Federation |
| --- | --- | --- |
| `fed.effect_status` | Any local caller (local effect-status consumers; a send-log miss proves non-execution only for change requests, because pure-call effect ids are never logged, fed-wire §8.8) | Never federated |
| `callosum.identity_read` | Any local caller | Never federated |
| `callosum.computers_read` | reserved:cingulate, reserved:cerebellum, reserved:claustrum, reserved:plexus, reserved:entorhinal, reserved:engram or direct caller | Never federated |
| `callosum.device_names` | `reserved:cingulate` | Never federated |
| `callosum.fleet_keybook_read` | nonce-verified `fleet-guard/v1` module, reserved:cingulate or reserved:entorhinal | Never federated |
| `callosum.fleet_keybook_watch` | nonce-verified `fleet-guard/v1` module, reserved:cingulate or reserved:entorhinal | Never federated |
| `callosum.fleet_result_report` | nonce-verified `fleet-guard/v1` module; issuer only | Never federated |
| `callosum.fleet_revoke_sign` | nonce-verified `fleet-guard/v1` module; issuer only | Never federated |
| `callosum.fleet_deny_sign` | nonce-verified `fleet-guard/v1` module; issuer only | Never federated |
| `callosum.fleet_resync` | nonce-verified `fleet-guard/v1` module | Never federated |
| `callosum.fleet_record_status` | nonce-verified `fleet-guard/v1` module, reserved:cingulate or direct caller; a guard sees only records it issued | Never federated |
| `callosum.fleet_record_status_watch` | nonce-verified `fleet-guard/v1` module, reserved:cingulate or direct caller; a guard sees only records it issued | Never federated |
| `callosum.fleet_computers_read` | Direct caller (desktop app, `ck` terminal app) | Never federated |
| `callosum.permission_recovery_status` | reserved:entorhinal or direct caller | Never federated |
| `callosum.permission_recovery_hold` | registered reserved:entorhinal | Never federated |
| `callosum.permission_recovery_start` | registered reserved:entorhinal | Never federated |
| `callosum.permission_recovery_preview` | direct caller | Never federated |
| `callosum.permission_recovery_override` | direct caller | Never federated |
| `callosum.account_read` | Any local caller (including the local management client) | Never federated |
| `callosum.account_pin_read` | `reserved:ckbus` only | Never federated |
| `callosum.hub_read` | `reserved:ckbus` only | Never federated |
| `callosum.hub_watch` | `reserved:ckbus` only | Never federated |
| `callosum.hub_set` | Direct caller (desktop app, `ck`), with operator confirmation | Never federated |
| `callosum.hub_move_read` | Direct caller (`ck`) | Never federated |
| `callosum.hub_move` | Direct caller (`ck`), with operator confirmation | Never federated |
| `callosum.hub_leave` | Direct caller (`ck`), with operator confirmation for a new cancellation | Never federated |
| `callosum.leaf_bridge_open` | `reserved:ckbus` only | Never federated |
| `callosum.peer_keys_read` | Any local caller; params ignored; vault-only key kinds, `class` and `pairing_id` only for `reserved:claustrum`; bus seal key only for `reserved:ckbus`, `reserved:claustrum` and `reserved:engram` | Never federated |
| `callosum.peer_keys_watch` | Any local caller; same filtering as `callosum.peer_keys_read`; params ignored | Never federated |
| `callosum.computer_add_open` | Direct caller (desktop app, `ck`) | Never federated |
| `callosum.computer_add_confirm` | Direct caller (desktop app, `ck`), with operator confirmation | Never federated |
| `callosum.computer_add_decline` | Direct caller (desktop app, `ck`) | Never federated |
| `callosum.computer_add_read` | Direct caller (desktop app, `ck`) | Never federated |
| `callosum.computer_add_watch` | Direct caller (desktop app, `ck`) | Never federated |
| `callosum.computer_add_take_back` | Direct caller (desktop app, `ck`) | Never federated |
| `callosum.device_approvals_read` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.device_approvals_watch` | Direct caller (`ck` terminal app, desktop app) | Never federated |
| `callosum.device_approval_answer` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.enroll` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.login` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.rename` | Direct caller (`ck`, trusted desktop app) | Never federated |
| `callosum.self_removal_preview` | Direct caller (`ck`); checks only this computer's removal before asking for its code, without signing or deciding it | Never federated |
| `callosum.device_remove` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.device_removal_cancel` | Direct caller (`ck` terminal app, desktop app, `ck` commands); operator confirmation | Never federated |
| `callosum.device_removal_other_start` | Live local direct route with the daemon's `alfonso-desktop` operator-app stamp | Never federated |
| `callosum.device_removal_other_state` | Live local direct route with the daemon's `alfonso-desktop` operator-app stamp | Never federated |
| `callosum.device_removal_other_confirm` | Live local direct route with the daemon's `alfonso-desktop` operator-app stamp | Never federated |
| `callosum.device_removal_other_cancel` | Live local direct route with the daemon's `alfonso-desktop` operator-app stamp | Never federated |
| `callosum.withdraw` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.join_material` | Direct caller (`ck account`) | Never federated |
| `callosum.join_proofs` | Direct caller (`ck account`) | Never federated |
| `callosum.join_adopt` | Direct caller (`ck account`) | Never federated |
| `callosum.join_enroll` | Direct caller (`ck account`) | Never federated |
| `callosum.join_copy` | Direct caller (`ck account`) | Never federated |
| `callosum.join_status` | Direct caller (`ck account`) | Never federated |
| `callosum.join_cancel` | Direct caller (`ck account`) | Never federated |
| `callosum.join_accept_new_key` | Direct caller (`ck` commands) | Never federated |
| `callosum.join_new_start` | Direct caller (`ck account`) | Never federated |
| `callosum.join_new_code` | Direct caller (`ck account`) | Never federated |
| `callosum.join_new_message` | Direct caller (`ck account`) | Never federated |
| `callosum.join_new_approval` | Direct caller (`ck account`) | Never federated |
| `callosum.join_new_accept` | Direct caller (`ck account`) | Never federated |
| `callosum.join_new_stop` | Direct caller (`ck account`) | Never federated |
| `callosum.join_leave` | Direct caller (`ck account`) | Never federated |
| `callosum.devices_read` | Direct caller (`ck` terminal app) | Never federated |
| `callosum.devices_watch` | Direct caller (`ck` terminal app, desktop app) | Never federated |
| `callosum.sharing_set` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.roster_set_class` | Direct caller (`ck` commands) | Never federated |
| `callosum.peer_set_profile` | Direct caller (`ck` commands) | Never federated |
| `callosum.remote_pair_set_profile` | Direct caller (`ck` commands) | Never federated |
| `callosum.expose_edit` | Direct caller (`ck` commands) | Never federated |
| `callosum.device_access_read` | Direct caller | Never federated |
| `callosum.device_access_watch` | Direct caller | Never federated |
| `callosum.device_access_preview` | Direct caller | Never federated |
| `callosum.device_access_save` | Direct caller; operator confirmation when widening access | Never federated |
| `callosum.device_access_reset` | Direct caller; operator confirmation when widening access | Never federated |
| `callosum.restore_read` | Direct caller or eligible paired app on a Callosum route | By declaration only: release-proven phone or paired Alfonso |
| `callosum.restore_watch` | Direct caller or eligible paired app on a Callosum route | By declaration only: release-proven phone or paired Alfonso |
| `callosum.restore_todo_set` | Direct caller or eligible paired app on a Callosum route; no presence check | By declaration only: release-proven phone or paired Alfonso |
| `callosum.computer_read` | Direct caller or eligible paired app on a Callosum route; no presence check | By declaration only: release-proven phone or paired Alfonso |
| `callosum.computer_watch` | Direct caller or eligible paired app on a Callosum route; no presence check | By declaration only: release-proven phone or paired Alfonso |
| `callosum.computer_notes` | Direct caller or eligible paired app on a Callosum route; no presence check | By declaration only: release-proven phone or paired Alfonso |
| `callosum.computer_update_accept` | Eligible paired phone or app on a Callosum route; service verifies the approval | By declaration only: release-proven phone or paired Alfonso |
| `callosum.computer_update_start` | Eligible paired phone or app on a Callosum route; service checks the kept approval | By declaration only: release-proven phone or paired Alfonso |
| `callosum.computer_update_withdraw` | Eligible paired phone or app on a Callosum route; no presence check | By declaration only: release-proven phone or paired Alfonso |
| `callosum.pairing_qr_open` | Direct caller (`ck` terminal app) | Never federated |
| `callosum.pairing_qr_watch` | Direct caller (`ck` terminal app) | Never federated |
| `callosum.pairing_qr_confirm` | Direct caller (`ck` terminal app) | Never federated |
| `callosum.pairing_qr_cancel` | Direct caller (`ck` terminal app, desktop app), no prompt | Never federated |
| `callosum.account_devices_read` | Direct caller | Never federated |
| `callosum.pairing_candidates_read` | Direct caller (`ck` terminal app, desktop app) | Never federated |
| `callosum.pairing_candidates_watch` | Direct caller (`ck` terminal app, desktop app) | Never federated |
| `callosum.unpair` | Direct caller (`ck` terminal app, desktop app) | Never federated |
| `callosum.start_anew` | Direct caller (`ck` terminal app, desktop app) | Never federated |
| `callosum.pairing_computer_open` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.computer_add_open` | Direct caller (Alfonso on this computer, `ck`) | Never federated |
| `callosum.computer_add_confirm` | Direct caller (Alfonso on this computer, `ck`) | Never federated |
| `callosum.computer_add_decline` | Direct caller (Alfonso on this computer, `ck`) | Never federated |
| `callosum.computer_add_read` | Direct caller (Alfonso on this computer, `ck`) | Never federated |
| `callosum.computer_add_watch` | Direct caller (Alfonso on this computer, `ck`) | Never federated |
| `callosum.computer_add_take_back` | Direct caller (Alfonso on this computer, `ck`) | Never federated |
| `callosum.pairing_computer_watch` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.pairing_computer_confirm` | Direct caller (`ck` terminal app, desktop app, `ck` commands); `app` only on a stamped trusted-app route | Never federated |
| `callosum.remote_pairing_open` | Direct caller | Never federated |
| `callosum.remote_pairing_batch_open` | Direct caller or stamped trusted app; only the stamped app can use `device_key` | Never federated |
| `callosum.remote_pairing_batch_watch` | Direct caller or stamped trusted app | Never federated |
| `callosum.remote_pairing_batch_cancel` | Direct caller or stamped trusted app | Never federated |
| `callosum.remote_pairing_offer_watch` | Stamped trusted app with a batch capability | Owned phone/app peer session only; see fed-wire §3.10 |
| `callosum.remote_pairing_offer_accept` | Stamped trusted app with a batch capability | Owned phone/app peer session only; see fed-wire §3.10 |
| `callosum.remote_pairing_offer_report` | Stamped trusted app with a batch capability | Owned phone/app peer session only; see fed-wire §3.10 |
| `callosum.remote_pairing_watch` | Direct caller | Never federated |
| `callosum.remote_pairing_confirm` | Direct caller | Never federated |
| `callosum.remote_pairing_cancel` | Direct caller | Never federated |
| `callosum.remote_pairing_candidates_read` | Direct caller | Never federated |
| `callosum.remote_pairing_permission_set` | Direct caller | Never federated |
| `callosum.introduce` | Direct caller | Never federated |
| `callosum.introduce_ask` | `reserved:callosum` | Never federated |
| `callosum.introduce_confirm_local` | `reserved:callosum` | Never federated |
| `callosum.approval_key_confirm` | Trusted desktop route with the daemon's `operator_app: alfonso-desktop` stamp | Never federated |
| `callosum.companion_authorize` | Trusted desktop route with the daemon's `operator_app: alfonso-desktop` stamp | Never federated |
| `callosum.local_approval_key_register` | Trusted desktop route with the daemon's `operator_app: alfonso-desktop` stamp | Never federated |
| `callosum.vault_approval_key_register` | `reserved:claustrum` | Never federated |
| `callosum.vault_approval_key_remove` | `reserved:claustrum` | Never federated |
| `callosum.local_tap_key_register` | Trusted desktop route with the daemon's `operator_app: alfonso-desktop` stamp | Never federated |
| `callosum.local_tap_key_status` | Trusted desktop route with the daemon's `operator_app: alfonso-desktop` stamp | Never federated |
| `callosum.local_approval_key_status` | Trusted desktop route with the daemon's `operator_app: alfonso-desktop` stamp | Never federated |
| `callosum.local_approval_key_standing` | Trusted desktop route with the daemon's `operator_app: alfonso-desktop` stamp | Never federated |
| `callosum.local_approval_key_remove` | Trusted desktop route with the daemon's `operator_app: alfonso-desktop` stamp | Never federated |
| `callosum.vault_hold_clear` | Direct caller | Never federated |
| `callosum.shared_permissions_use` | Direct caller. If there is something to confirm, always uses the CortexKit service's "Verify it's you" check. | Never federated |
| `callosum.replacement_read` | Any local caller | Never federated |
| `callosum.replacement_watch` | Any local caller | Never federated |
| `callosum.replacement_keep` | Direct caller, with the CortexKit service's confirmation | Never federated |
| `callosum.pairing_cancel` | Direct caller (`ck` terminal app, desktop app, `ck` commands) | Never federated |
| `callosum.push_device_read` | `reserved:prefrontal` | Never federated |
| `callosum.push_targets_read` | `reserved:prefrontal` | Never federated |
| `callosum.push_submit` | `reserved:prefrontal` | Never federated |
| `callosum.paired_devices_read` | reserved:claustrum or reserved:ckbus; returns caller-scoped paired devices, account tombstones and this computer's serving static public key in `self` | Never federated |
| `callosum.paired_devices_watch` | reserved:claustrum or reserved:ckbus; watches the same caller-scoped pairing inventory | Never federated |
| `callosum.remote_providers_read` | reserved:prefrontal or reserved:astrocyte; local reserved principals only, returns verified computers and registered re-exports | Never federated |
| `callosum.remote_providers_watch` | `reserved:prefrontal`; local reserved principal only, watches the same remote-provider inventory | Never federated |

`callosum.remote_providers_read {}` is a query for prefrontal's remote tool
targets, also served to the Spending Tracker (`reserved:astrocyte`), which reads
the list on demand with a short cache and does not watch.
`callosum.remote_providers_watch {}` has `delivery: "watch"`: it sends
one full snapshot on open, then changed snapshots at most once per second.
Changes coalesce, and unsubscribe, drain and shutdown end it as they end
`devices_watch`. Callosum re-reads the inventory when one of its inputs reports
a change, and at least every 30 seconds for changes made by another process. Both
require empty object params and refuse other principals with
`fed_not_authorized` before looking up inventory state: the read accepts
`reserved:prefrontal` or `reserved:astrocyte`, while the watch accepts
`reserved:prefrontal` only.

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

`modules_known: false` says that nobody knows which modules the computer offers here:
it has never sent its list, the stored list wasn't accepted by this version, or its
modules couldn't be registered. `modules` can then be empty or incomplete, so don't
store or decide anything from it. Without the member, `modules` is the whole answer, also
if it's empty. After a start, both operations answer `fed_not_ready` until the stored
list of each paired computer was looked for, or for 30 seconds at most. Ask again soon.
Later, a computer whose list wasn't looked for yet has `modules_known: false` instead.

`reachable` reports whether a session is up when the snapshot is taken. When
callosum marks a computer away, the entry includes `away_since_ms`: the same
timestamp as in `fed_peer_away`, as a decimal string in Unix milliseconds.
For a session drop, this is the disconnect time, shown only after the
reconnect grace period expires. If callosum restores an offline computer from
a saved catalog without a recorded disconnect time, it uses the restore time.
The field is absent after the computer reconnects and whenever the computer
has not been marked away.

Introducing, removing, or changing `away_since_ms` advances `version`. The
watch reflects a computer going away or coming back within a second.
A change only to `reachable`, such as a brief drop inside the grace period,
does not advance `version` or trigger a watch update. Pairing, unpairing,
renames, class or trust changes, and changes to the registered re-export set
also trigger an update when they change the inventory. `version` is a
decimal-string change marker shared by reads and watches within the process,
not a count of writes or a durable clock. Intermediate changes may coalesce.
Samples generated by the production builder are in
`test-vectors/remote-providers-v1/` and, for `modules_known` and the refusal,
[`test-vectors/remote-providers-v1.4/`](../test-vectors/remote-providers-v1.4/README.md).

Operations that have been removed answer like any unknown method:
`fed_bad_request` with the message `unknown management method '<name>'`. This
applies to the waiting-call tools (`federation_call_when_online`,
`federation_call_status` and `federation_call_cancel`) and to the tool-provider
operations `role.describe` and `tool.catalog`.

These operations are the reverse: they are served only to peers and to no local
caller. A local call answers `fed_bad_request`, as an unknown method does.

| Operation | Local callers | Federation |
| --- | --- | --- |
| `callosum.consent_key_register` | None | Peers only: a roster phone whose current session has the release-build mark (fed-wire.md §3.6.1), without an exposure entry (§8.3). A phone with an Android proof also sends the key's certificates in `chain`; no other phone may |
| `callosum.consent_key_status` | None | Peers only: a current app pairing, or a phone that may call `callosum.consent_key_register` |
| `callosum.computer_approval_deliver` | None | A current verified phone, on its own session only; never forwarded or re-exported |
| `callosum.computer_approval_ready` | None | A current verified phone, on its own session only; never forwarded or re-exported |
| `callosum.consent_key_remove` | None | Peers only: the same caller rule as `callosum.consent_key_status`, over the device's own session; never forwarded or re-exported |
| `callosum.tap_key_register` | None | Peers only: the same caller rule as `callosum.consent_key_status`. An Android phone also sends the key's certificates in `chain`; no other device may ([A second key that signs without asking](#a-second-key-that-signs-without-asking)) |
| `callosum.tap_key_status` | None | Peers only: the same caller rule as `callosum.consent_key_status` |
| `callosum.approval_key_standing` | None | Peers only: the same caller rule as `callosum.tap_key_status` |
| `callosum.presence_watch` | None | Peers only: the same caller rule as `callosum.consent_key_status`, over `subscribe` |
| `callosum.presence_answer` | None | Peers only: the same caller rule as `callosum.consent_key_status`; advertised as a query |
| `callosum.presence_request_status` | None | Peers only: offered alongside `callosum.presence_answer`; a query served on that device's own session, never forwarded or re-exported |
| `callosum.own_declared_operations_read` | None | Peers only: roster phones and simulators, without an exposure entry; rows only for a release-proven phone |
| `callosum.own_proof_read` | None | Peers only: every roster phone, without an exposure entry; answers about the calling phone only |
| `callosum.own_declared_operations_watch` | None | Peers only: same caller rule as `callosum.own_declared_operations_read`, over `subscribe` |

Register and status include `computer` (this computer's static public
key, 64 lowercase hex), `device_fingerprint` (the calling device's fingerprint,
32 lowercase hex) and `pairing_id` (its current `<incarnation>:<ceremony counter>`)
in every success reply. Register replies have `state: "registered"`,
`"already_registered"` or `"replaced"` and a `fingerprint` (SHA-256 of the
SEC1 approval-key bytes, 64 lowercase hex). Status replies have
`state: "registered"` and `fingerprint`, or `state: "none"` without
`fingerprint`. Status hashes the registered key's original bytes, SEC1 for
P-256 or DER for RSA. The three identity fields are present in both states. Re-pairing
drops the key, so status returns `none` with a new `pairing_id` and the phone
registers again. Production-handler samples live in
`test-vectors/config-consent-v3/key-operations.json`.

A phone with an Android proof registers with
`{"public_key": "<base64url>", "chain": ["<base64url>", ...]}` (fed-wire.md §8.3).
Its registration has three more refusals, and none of them changes the key that
the phone has:

| `code` | Meaning |
|---|---|
| `attestation_required` | `chain` is missing. A Callosum from before `android-approval-key-v1` gives this answer to every Android phone. |
| `attestation_refused` | The certificates fail a check. `detail.reason` says which. A key that was refused once stays refused, so the phone needs a new one. |
| `attestation_unavailable` | The computer has no copy of Google's list of withdrawn keys from the last 7 days and couldn't load one. The phone tries again at the next approval or its next start. |

| `detail.reason` | Meaning |
|---|---|
| `unlocked` | The bootloader was unlocked, or the system not verified, when the key was made. |
| `not_hardware` | The key isn't in secure hardware that Google vouches for. |
| `revoked` | A certificate of the chain is on Google's list. |
| `other_app` | The key belongs to an app that isn't ours. |
| `person_check` | The key doesn't ask the person before every single use, or the hardware doesn't vouch for that. |
| `invalid` | Another check failed, for example the certificates are for another key or another phone. |

An Android phone's key also goes without a call from the phone: when its proof
of the genuine app stops being `accepted` (`callosum.own_proof_read`), and when
Google withdraws one of the key's own certificates. Everything then happens as
after `callosum.consent_key_remove`: open confirmation requests end, status
returns `none`, and the members leave the phone's row. Production samples are in
[`android-approval-key-v1`](../test-vectors/android-approval-key-v1).

`callosum.consent_key_remove {}` is a mutation on the device's own paired
session to this computer. It takes exactly empty object params; there is no
device selector. It removes only the key for the caller's current pairing,
whether a phone or an app and whether the key is P-256 or RSA. It never prompts
and does not unpair the device. Its bare reply is `{"state":"removed"}` if the
key was deleted, or `{"state":"none"}` if the pairing already held no key. A
retry of the same effect replays the recorded reply. After removal, status
returns `none` and the app's `approval_key_fingerprint` disappears from the
`claustrum` projection of `paired_devices_read` and `paired_devices_watch`.
The paired-device watch is notified of that change. A phone's row loses its
approval-key members in the same way. Production samples are in `test-vectors/desktop-approver-v2.2/`.

For `consent/v1`, Connected Devices can file a `config_plan` card when a phone
has a key registered with release-build proof (fed-wire.md §3.6.1), or a paired
Desktop has a confirmed key. The key must be for the current pairing. This
computer's own registered Desktop key also counts if Approvals (`cingulate`)
advertises `config-plan-local/v1` in its live catalog. If none of these keys
can answer, Connected Devices returns `approval_surface_unavailable` to the
daemon without filing a card.

Connected Devices lists `consent.strict/v1` in the `control_ops` of its HELLO beside
`consent/v1`. No request comes under that name: it says that Connected Devices refuses
a yes to a card with content the card can't explain, spells out hidden characters, and
lets a yes that was never used expire, as described below. The daemon sends settings
cards only to a Connected Devices that lists it.

**Waiting requests.** Connected Devices lists `consent.waits/v1` in the
`control_ops` of its HELLO beside `consent/v1`. No request comes under that name:
it says that a `consent/v1` request may carry these members beside `plan`. None of
them is part of the plan's digest.

| Member | Meaning |
| --- | --- |
| `waits` | `true`: the card has no deadline, and the request stays open until a person has answered or the card is gone. Without it, or with `false`, the card ends after five minutes and every end without an approval is `declined`. |
| `replaces` | Only with `waits`: the `plan_digest` of the earlier waiting request whose place this one takes. The daemon sends no CANCEL for that one; it's answered `expired` once the new card is there. |
| `field_texts`, `field_directions` | With or without `waits`: two lists, each with one entry for every entry of `plan.changeset.fields` in the same order, which say each change in words. Connected Devices passes each on as a member of the same name beside `config_plan` in the filing, if Approvals provides `config-plan-texts/v1`. Each entry names its setting with `module_id`, `path` and `project_id`. A list that doesn't match the plan's settings row by row, a list with more than 32 KiB, or a value that isn't a list is left out. If Approvals refuses the form of the filing (`elicitation_invalid_request`), Connected Devices files it once more without both. The card is filed all the same. |
| `authors`, `field_authors` | With or without `waits`: who changed the settings files. `field_authors` has one entry for every entry of `plan.changeset.fields` in the same order, with positions in `authors` and `others`. Beside the plan, not part of its digest. If the running Approvals names `config-plan-authors/v1` in its `capabilities.provides`, the filing carries them as `changed_by`, by setting: at most 4 authors for one change, `others: true` for anybody more or unknown, no row for a change about which nothing is known. |
| `answers`, `note` | With or without `waits`: words for the two answers and one sentence beside them. With `config-plan-authors/v1` they go into the filing as `answer_words` (`approve`, `decline`, `note`), all three or none. What an answer means doesn't change. |
| `note_code` | With or without `waits`: what a "no" does with the settings file, as a word (1 to 32 characters `a-z 0-9 _`), such as `leaves_the_file`. If the running Approvals names `config-plan-decline-does/v1` in its `capabilities.provides`, the filing carries the word as `decline_does`, also one that Connected Devices doesn't know. |

A waiting request is answered with one of these:

| Answer | When |
| --- | --- |
| `approved` | A person approved, and the statement passed every check. |
| `declined` | A person pressed Decline. Nothing else is `declined`. |
| `expired` | Every other end of the card: somebody else withdrew it, a newer request took its place, or it couldn't be reopened after a refused approval. |
| error `approval_surface_unavailable` | No device can answer, two cards wait already and this request replaces neither of them, or Approvals can't be reached or doesn't provide `config-plan-no-expiry/v1`. The daemon asks again later. |
| error `approval_plan_too_large` | The plan doesn't fit on the card. Asking again doesn't help. |
| error `invalid_request` | The request contradicts itself: its digest, revision or input vector isn't the plan's, `replaces` names its own plan, or a member can't be read. |

The card is filed without `expires_in_ms`. An approval's `issued_at_ms` must be no
earlier than the first filing and no later than now, with the usual 30 seconds of
clock skew on both sides. All other checks are those of a card with a deadline.

After a restart of either side the daemon sends the same request again. Connected
Devices finds the card by the plan's digest and goes on with it, so an answer given
meanwhile counts. If Approvals no longer has the card, a new one is filed. An answer
that Connected Devices has given may have got lost with the connection, so its next
process gives it once more. That holds for ten minutes after the answer, and only
until a person answers another settings card. After that, and always within one process,
a new request for an answered plan asks the person again.

A CANCEL for a waiting request withdraws its card, a lost connection doesn't. To tell
them apart, Connected Devices calls the daemon once after either: only a connection
that still works answers. A CANCEL after the daemon has announced that it will stop
Connected Devices keeps the card too. Two minutes after its start, Connected Devices
withdraws every card for which no request has come. A request that came while
Connected Devices was still starting, and so got an error, keeps its card for ten
minutes: the daemon asks again within that time. If its filing was never
confirmed, the card is looked up with `consent.get {"dedup_key"}`, for which
Approvals must provide `consent-get-by-key/v1`. Without that, the row is kept for a
later request, at most 30 days.

The daemon's plan carries the core service's settings file, and a module's
settings declaration, as whole documents before and after the change. In the
card's `policy_changes` rows of kind `subc_jsonc` and `declaration`, `old` and
`new` hold only the members that differ, in their original nesting. A member on
one side only was added or removed. An array, a hidden value or any other value
that isn't an object on both sides is shown whole. When members were left out,
`reason` says so, on its own line after any reason the daemon gave. If nothing
differs, both sides are `{}`. A row is still limited to 4,096 bytes per side; a
change beyond that files no card and returns `approval_surface_unavailable`.
The plan repeats a changed module entry of that file under `launch_manifests`;
the card leaves out that copy when the `subc_jsonc` row shows the same change.
It also leaves out the `apply_plan` members that only help the daemon apply the
plan safely: `previous`, `snapshot`, `reviewed_programs`, `edit_plan`,
`tuple_targets`, `project_approval_digests`, `fleet_records` and
`review.edit_registry`. Every other member that the card has no place for goes into
`other_sections`, and an answering app offers only Decline for such a card.
Connected Devices accepts no approval for it either: a signed one is reported with
the code `decision`, and the card asks again.

Every text of the plan shows a control, invisible or reordering character as its
code: a line break is `\u{a}`, a right-to-left override `\u{202e}`. A `\u{` that
stands in the text itself becomes `\u{5c}u{`, so two different values never look the
same. In `field_texts` and `field_directions` line breaks and tabs become spaces
first.

Three members of `config_plan` come from `apply_plan` members that used to stay in
`other_sections.apply_plan` in every case. Connected Devices sends them only if
Approvals provides `config-plan-files/v1` in its live catalog entry. Otherwise,
or when the catalog can't be read, they stay in `other_sections.apply_plan`
under the daemon's names.

```json
"files": [{"module_id": "aft", "operation": "write", "scope": "project", "scope_id": "<project id>", "folder": "/home/example/repos/project", "file": ".cortexkit/aft.jsonc"}],
"safety_level": {"old": null, "new": "locked"},
"replaces_unreadable_settings": {"module_id": "daemon", "message": "<the service's sentence>"}
```

- `files`, from `project_file_approvals`, has 1 to 64 entries, one for each
  workspace or project settings file that the plan approves. `operation` is
  `write` when CortexKit writes the file, `adopt` when the file on disk is
  accepted as it is, and `removed` when the person deleted the file and the plan
  accepts that. The daemon sends the last one as `adopt` with a null
  `candidate_digest`. `scope` is `workspace` or `project`, `scope_id` is that
  workspace's or project's id, and `file` is relative to `folder`. A project can
  have several folders: a file moved from one to another is a `removed` row and
  an `adopt` row that differ in `folder`. If any entry
  has an unknown member, operation or layer, or the list has more than 64
  entries, the whole list stays in `other_sections`. So does a list with a
  `write` whose `missing_approved` is true: the approved file was deleted from
  disk, and the daemon applies the setting without creating the file again,
  which the card can't say.
- `safety_level`, from `level_plan`, has the new level in `new`: `open`,
  `balanced`, `careful` or `locked`. `old` is the level before, from
  `level_plan_from`: one of the same four, or `custom` when the settings matched
  no level. It is null when the daemon doesn't send `level_plan_from`. If either
  has another value, or `level_plan_from` comes alone, both stay in
  `other_sections`.
- `replaces_unreadable_settings`, from `replaces_invalid_layer`, says that the
  settings file of `module_id` can't be read and that this change replaces it.
  `message` is the daemon's reason. It never repeats a value or a line of the
  file.

`module_id` and `scope_id` are at most 128 bytes, `folder` and `file` 1,024, and
`message` 512, counted with the hidden characters spelled out; none is empty. `file`
has no empty, `.` or `..` part. No two `files`
rows have the same `module_id`, `scope`, `scope_id`, `folder` and `file`. For a
plan beyond one of these limits, Connected Devices files no card and returns
`approval_surface_unavailable`. A card can have
`files` or `replaces_unreadable_settings` as its only content, but not
`safety_level`.

For a paired config-plan approval the answering device signs JCS canonical JSON with
exactly these ten string members: `v: "ck-config-consent/v3"`, `computer`,
`device_fingerprint`, `pairing_id`, `elicitation_id`, `plan_digest`,
`base_revision`, `decision`, `issued_at_ms` and `round`. The three identity values come
from register or status; the card id and plan fields come from the
card the device rendered. The signed `round` is the canonical decimal reopen
count: an absent `round` on the initial card is signed as `"0"`; after a reopen,
sign the decimal form of the integer `round` used as `consent.answer.expectedRound`.
Callosum checks the id against the card it filed, the plan fields against its
binding, and the signed round against the answered card. Its private `correlation`
stays in that binding, not in the statement. V1 and v2 statements are refused at
`parse` with reason code `signature`. The signer must still have the pairing
named in the statement. A phone uses its registered P-256 key; a paired
Desktop uses its confirmed P-256 or RSA-2048 key for that pairing, as for
presence. In a config-plan answer, `signature_b64url` is unpadded base64url of
the DER ECDSA signature for P-256 or the raw, exactly 256-byte
RSASSA-PKCS1-v1_5 signature for RSA-2048, both over the unchanged statement
bytes with SHA-256. Phone and paired Desktop vectors are in
`test-vectors/config-consent-v3/` and `test-vectors/config-consent-v7.0/`.

This computer's trusted local Desktop signs JCS canonical JSON with exactly
these nine string members: `v: "ck-config-consent-local/v1"`, `computer`,
`local_key_fingerprint`, `elicitation_id`, `round`, `plan_digest`,
`base_revision`, `decision` and `issued_at_ms`. `computer` is this computer's
64-lowercase-hex static public key, and `local_key_fingerprint` is the
64-lowercase-hex SHA-256 of the exact registered bytes (65-byte uncompressed
P-256 SEC1 or 294-byte RSA-2048 SPKI DER). It is the fingerprint returned by
`callosum.local_approval_key_status`. There is no pairing ID or paired device
fingerprint in a local statement. Connected Devices checks the fingerprint and
signature against the key currently in the local slot, with the same card,
round, clock skew and signature checks as for a paired statement. Replacing
or removing the local key makes an approval signed with the old key unusable.
The two versions are not interchangeable. In both versions an approval needs
`decision: "approved"` and the `approve` choice; a decline never authorizes
the change. On requester records, Approvals identifies a local answer with
`answered_surface: "operator_app"` and no `answered_device`. A paired answer
has `answered_device` and no `answered_surface`. For an approval, Connected
Devices checks that the route matches the signed version and that a paired
answer's device equals its signed `device_fingerprint`. A mismatch is reported
as an unverified approval. See `test-vectors/config-consent-vectors-v8.0/` for
examples. `test-vectors/config-consent-vectors-v8.1/` adds cards for a module
restart, for changes that wait for the core service to restart, for a hidden
value, for two settings edited at once, for workspace and project settings files,
for a changed safety level and for a replaced settings file.

Connected Devices advertises `presence-request/v1`. The daemon sends it a
`presence.request` to verify the person on the device that opened the route.
The device must be a release-proven phone or an app in the current roster.
Both need a key registered for that pairing; a device without one returns
`unavailable` with `no_key`. App routes do not carry a production build stamp.
Until the presence registry is ready, Connected Devices replies `unavailable`
with reason `not_ready`. It gives the same reply to every new presence or review
request once the daemon has announced that it will stop Connected Devices, and
sends no notice or alert for it. Requests that are already open can still be
answered; fed-wire.md §8.7 and §8.9 have the rules.

`callosum.presence_watch {}` is a live watch for requests sent to this device.
A newly opened watch first sends every request still open for this device.
The device discards the requests it held from the old watch and rebuilds its
list from these notices. The watch then sends new requests as they arrive:

```json
{"request_id":"<32 hex>","asked_by":"<requesting module>","summary":"<text to show>","summary_sha256":"sha256:<64 hex>","expires_at_ms":1700000000000,"computer":"<64 hex>","device_fingerprint":"<32 hex>","pairing_id":"<incarnation>:<ceremony counter>"}
```

`summary_sha256` hashes the exact UTF-8 bytes of `summary`. The three identity
fields are the same as in `callosum.consent_key_status`. Every open watch on this
pairing sees the requests. Closing a watch does not cancel them. When a request
ends, the watch sends `{"request_id":"<32 hex>","ended":"answered"}`; `ended` can
also be `expired` or `withdrawn`. The watch stays open for other requests.
Removing the pairing's key ends its open requests as `withdrawn` on the device
watch and `unavailable` with reason `no_key` to the daemon.
Replacing the key ends the device's open presence watches as `lagged`.
Registering a key again after a removal ends those that opted in to any-device
notices or reviews, because the removal cleared the opt-in. Open the watch
again: a request for this device stays open, is replayed there, and is answered
with the new key.
Registering the key the pairing already has changes nothing.

After the device verifies the person, it calls `callosum.presence_answer` with
`{request_id, statement, signature}`. The `statement` is exact RFC 8785 canonical
JSON text with these eight string members: `answer` (`approve` or `decline`),
`computer`, `device_fingerprint`, `expires_at_ms` (the notice's integer written
as a decimal string), `pairing_id`, `request_id`, `summary_sha256`, and
`v: "cortexkit-operator-presence-v1"`. The verifier takes the signature algorithm
from the approval key registered for this pairing. For P-256 (including all
phones), `signature` is standard base64 of the DER ECDSA P-256 signature. For
RSA-2048 it is standard base64 of the raw, exactly 256-byte RSASSA-PKCS1-v1_5
signature. Both sign the unchanged statement bytes with SHA-256. With a valid
statement, a signature of the wrong length or shape is a `signature` refusal.
To decline without a signature,
send `{"request_id":"<32 hex>","answer":"decline"}` from the same device and
pairing instead. An unsigned answer cannot approve a request.

Clients should send the answer as a query. The request often comes from
inside another change the same device sent, such as a `consent.answer` that
needs presence, and a client that sends its changes one at a time would hold
the presence answer behind that change until both time out. For older
clients, an answer sent as a mutation is still accepted and uses the serving
ledger.
The first valid answer returns `{}` and ends the request. While the answered
request remains in the recent ended list, the same device and current pairing
can retry the same decision and get `{}` again. A signed retry must still
verify for that request with the current approval key. A valid answer with a
different decision gets `fed_presence_already_answered`. Each answer is audited
separately, without recording the statement or signature.

A missing request, or one for another device or pairing, gets
`fed_presence_unknown`. If the computer cannot read its own records to check an
answer or a status query, it answers `fed_internal` instead: the request may
still be open, and the same answer can be sent again. A recent expired request gets `fed_presence_expired`
only on the request's device and current pairing. `fed_presence_bad_statement`
has `detail.reason`: `members` for the wrong shape or member types, `value`
for incorrect values, `canonical` for noncanonical JSON, or `signature` when
the signature cannot be verified. For the request, an approval means `verified`
and a signed or unsigned decline means `declined`. If it cannot be shown, the
result is `unavailable` with `not_release_proven`, `no_key`, `not_connected`,
`bad_request`, `busy` (eight requests are already pending for the device), or
`internal` (the device's records could not be read).
Expiry returns `unavailable` with `timed_out`. See `test-vectors/presence-v1/`
and `test-vectors/desktop-approver-v2.7/` for production-generated examples.

For a confirmation raised on a computer rather than a device route, the
daemon can ask every eligible paired device with one any-device request when
Connected Devices advertises `presence-request-any/v1`. The channel-0
`presence.request` carries `any_device: true` and `computer_name` instead of
`device`. A malformed body (including both routing fields, neither routing
field, or a missing computer name) gets a correlated `ERROR` with code
`bad_request` before it reaches the request handler.
`callosum.presence_watch {"any_device":true}` opts in to any-device notices.
That opt-in can be combined with the review opt-in below. This watch also
gets normal device-route notices. A watch with empty bytes, `{}`, or unsupported
JSON parameters opens as a plain watch and gets only device-route notices.
The last watch choice is remembered for that device's current pairing
even after a disconnect or a computer restart. A plain watch clears the opt-in,
as do unpairing, re-pairing, revocation, removal or replacement of the approval
key, and a trust import.

An any-device notice has all the members above, with that watch owner's
`device_fingerprint` and `pairing_id`, plus `any_device: true`,
`computer_name`, and `request_ref` next to `request_id`. `request_ref` is an
opaque 32-character lowercase hex string. It is the first 16 bytes of
HMAC-SHA256 of the request ID under a random key generated at process start.
The reference is the same in opening and ending notices for a request. It is
not part of the signed statement. Device-route notices do not carry it.
`computer_name` is the computer's display name, with hidden
characters stripped and at most 80 characters. If no name remains, Connected
Devices returns `unavailable` with `bad_request` before sending any notices.
`computer` remains the computer's paired static public key.

A device can keep the request open if its current pairing has the remembered
opt-in and an approval key, and is either a phone with a production build on
record or a Desktop with a confirmed key. The computer returns `unavailable`
with `not_connected` immediately if there is no such device. Otherwise, it
notifies eligible devices with open opted-in watches and holds the request
until `expires_at_ms` even when no watch is open. Disconnecting the last watch
does not end the hold. The daemon can have at most 16 requests open with
Connected Devices at once, counting held any-device requests, device-route
requests and settings approvals together: the client library answers the next
one with the error `resource_exhausted`. Connected Devices' own limit is higher
and applies if that one is raised: a new request past 32 holds returns
`unavailable` with `busy`. Holds do not survive a computer process restart.

When an any-device request is answered, only the device whose answer counted is
told `answered`, usually just before the reply to its `callosum.presence_answer`.
Every other device, and all of them if this computer's own prompt was answered
first, gets `withdrawn`.

At the start of the hold, Connected Devices asks Agent Coordination
(`prefrontal`) to send one plain "A confirmation is waiting" alert to each
eligible opted-in phone that did not get the watch notice. Desktops do not get
this alert. The alert is only a hint to reconnect: it has no request summary or
approval action.

A phone that was sent the request can still get the alert later, if its
connection is lost (no authenticated traffic for three keepalive intervals, or a
transport error) while the request is unanswered: it may never have shown the
request. The alert goes out when the computer notices the loss, with the
request's original expiry. Each phone gets at most one alert per request, so a
person can be alerted about a request they already saw. None is sent when the
phone unsubscribed or said goodbye, when Connected Devices itself ended the
watch or the session, when another live watch of that phone was sent the
request, when the phone's pairing, key or opt-in has changed, when less than
ten seconds are left, or during a daemon drain.

Connected Devices calls `push.confirmation_waiting` on its own local management
route (`reserved:callosum`), not through a paired device's route. It sends the
phone's `device` fingerprint, the `computer` static key and display
`computer_name` from the notice, the same `request_ref`, and `expires_at_ms` and
`event_ms` as integer milliseconds. When the request ends for any reason, it
calls `push.confirmation_ended` with `device`, `request_ref` and a strictly newer
`event_ms` for each phone it attempted to alert, even if the first call failed
or is still running. Recording the end first prevents a later send. Withdrawal
is best effort: the phone may still show the banner. Connected Devices does
not retry either call, and a missing alert or withdrawal never changes the
hold, the watch notices, or the reply to the daemon.

A watch that opts in later can replay every still-open request for which the
device had a qualifying pairing and key when the request started. The pairing
and key must still match, and a phone must prove its production build on the
new connection. On reconnect, rebuild the prompt list from the open notices;
ended requests are not replayed. Closing without answering is local app state.

Sign the same eight-member statement but set `v` to
`"cortexkit-operator-presence-any-v1"`. A signature for either purpose cannot
answer a request for the other purpose. A verified approval or explicit
decline (signed or unsigned) from any participant settles the whole request.
The answering device sees `answered`; other participants see `withdrawn`.
The daemon gets `verified` or `declined` and the answering fingerprint in
`device`. An equivalent retry by the winning device and pairing still gets
`{}`. A late answer from another participant gets `fed_presence_already_answered`.

A daemon cancellation or loss of the daemon request sends `withdrawn` to every
participant; expiry sends `expired`. Removing or replacing a pairing's approval
key withdraws that pairing's notice but does not settle the request on the other
devices. A device with a new key joins only requests that start after that key is
registered.
A lost watch, closing a prompt, cancelling an OS prompt, or failing to unlock
is not an answer.
An answer does not need an open watch. It counts if the device was sent the
request, even if its watch has closed since, as long as its pairing, key and
opt-in are unchanged. A device that was never sent the request, opted out,
lost its key or replaced it gets `fed_presence_unknown`. The same holds for an
answer to a full review.
Clients close the prompt permanently for `fed_presence_already_answered`,
`fed_presence_expired`, and `fed_presence_unknown`. A `fed_presence_bad_statement`
rejects only that answer. While the request is still open, the device may
decline or build and sign a fresh statement once. Do not resend the same bytes.
For `fed_busy`, `fed_not_ready`, or a dropped connection, retry only while
the watch still shows the request as open.

`callosum.presence_request_status {"request_ref":"<32 lowercase hex>"}` is a
read-only query on the device's own session to the requesting computer, offered
wherever `callosum.presence_answer` is offered. It returns `{"state":"open"}`
if the request is held and the device's current pairing and approval key match
its record at the start of the hold. A Desktop without a current confirmed
approval key gets `{"state":"unknown"}`. The query returns
`{"state":"ended"}` under the same binding rule if the request ended and its
reference is still retained. The computer retains up to 256 ended references,
no later than five minutes after the request's original expiry. All other
references return `{"state":"unknown"}`. The query gives no summary, reason,
or ability to answer. Neither `unknown` nor silence on the watch proves a
request ended. See `test-vectors/presence-any-v1.1/` for production samples.

#### The end of the replay and the time left

A new watch first sends every request that is still open. When Connected Devices
lists `presence-marks-v1` in its authenticated fed-wire hello on the current
ordinary session, a device can add `"marks": true` to the parameters of
`callosum.presence_watch`, alone or together with `any_device`, `reviews` or
both. The watch then differs in two ways:

- Every request notice has `remaining_ms`, the milliseconds left on the
  computer's clock when the notice is sent, as an integer. Each replay computes
  it anew. It is not part of the signed statement. The device counts down from
  receipt, on a clock that keeps running while the device sleeps. It doesn't
  compare `expires_at_ms` with its own clock, which may be wrong. A notice that
  arrived late therefore stays on the screen a little too long; an answer after
  the end gets `fed_presence_expired`. Review notices have this member on every
  watch.
- After the last replayed notice, the watch sends `{"replayed":true}` exactly
  once, also when no request was open. The device then knows that its list is
  complete. The replayed notices come in no particular order.

A request that starts after the replay comes after the mark. One that starts
while the replay is being queued comes exactly once, before or after the mark.
An `ended` notice can come at any time. A review that doesn't fit the session's
`max_body_bytes` is left out of the replay, and the mark comes all the same.

`marks` doesn't ask for more requests: `{"marks":true}` gets the same requests as
`{}`, and like `{}` it clears a remembered opt-in. `marks` itself is not
remembered; it holds only for the watch that was opened with it. A watch without
it gets neither the mark nor `remaining_ms` in notices other than reviews.

If the hello omits the feature, leave `marks` out. It is then an unknown member,
so the watch opens as a plain one and clears the opt-ins named beside it. Check
each new session's hello. See `test-vectors/presence-marks-v1/` for production
samples.

#### Displaying the question in the person's language

When Connected Devices lists `presence-words-v1` in its authenticated fed-wire
hello on the current ordinary session, a device can add `"words": true` to
`callosum.presence_watch`. It can combine `words` with any of `marks`,
`any_device`, and `reviews`. Like `marks`, `words` is never remembered and does
not opt into more requests. If the hello omits `presence-words-v1`, leave
`words` out: it is unknown and opens a plain watch, ignoring any other opt-ins
in the request. Check each new session's hello. Versions before 0.1.8 don't
announce it.

A watch that asks for `words` can receive one phrase in its request notices,
including replays: a `cortexkit-causes` phrase with `code`, `module`, and any
`values`. It is the phrase for `summary`, including for full reviews. The relay
copies the phrase from the local service. It leaves out malformed phrases,
phrases over 4096 bytes as compact JSON, and phrases that would make the notice
exceed the peer's `max_body_bytes`. A watch without `words` gets unchanged
notice bytes. An `ended` notice never carries `words`.

`summary` remains required. The phrase is display only and is not included in
the signed digest. An app shows a localized sentence only if its phrase
library renders the English for `words` exactly as `summary`, letter for
letter. Otherwise, including when the phrase is absent or unknown, the app
shows `summary`. `presence-request-words/v1` is the local relay manifest
capability that lets the service supply phrases; it is not a watch opt-in.
See `test-vectors/presence-words-v1/` for production-path samples.

#### Whether an answer counted

An answer passes two checks. Connected Devices checks it and closes the request.
The service then decides whether the answer counts. The reply `{}` and the
ordinary `ended` notice say only that the first check passed. The settings cards
of Approvals (`consent/v1`) use another protocol and never get the notice
described here.

When Connected Devices lists `presence-result-v1` in its authenticated fed-wire
hello on the current ordinary session, a device can add `"results": true` to
`callosum.presence_watch`, alone or together with any of `marks`, `words`,
`any_device` and `reviews`. Like `marks`, `results` is never remembered and does
not opt into more requests. If the hello omits the feature, leave `results` out:
it is unknown and opens a plain watch, ignoring any other opt-ins in the request.
Check each new session's hello.

The pairing whose signed answer settled a request then gets one more notice
once the service has decided, on each of its open watches with `results`:

```json
{"request_id":"<32 hex>","ended":"answered","result":{"counted":false,"answer_sha256":"<64 lowercase hex>","causes":[{"module":"subc","group":"permission","code":"approval_key_waits"}]}}
```

- `counted` is true if a yes counted or a no was taken. There are no `causes`
  then.
- `answer_sha256` is the SHA-256 over the exact UTF-8 bytes of the signed
  `statement`, one zero byte, and the decoded bytes of the `signature`, in
  this order.
- `causes` says why the answer did not count, the most important first. Each
  entry has exactly `module` (`subc`), `group` and `code`; free text and values
  are never passed on. A group that Connected Devices doesn't know is sent as
  `other`. The list is left out if none of the service's causes can be passed
  on or if the notice would exceed 1024 bytes with it.

It is sent for every kind of presence request, full reviews included, and always
after the ordinary `ended` notice of the request. The reply to
`callosum.presence_answer` can come before, between or after the two, or get
lost. The notice never has `request_ref`. Other devices that were asked get only
their ordinary `withdrawn`. An unsigned decline gets no such notice. A watch
without `results` gets unchanged notice bytes, and its queue limits stay the
same.

The device stores the digest of its answer before it sends the answer. It matches
a notice by computer, pairing, request ID and digest, and handles the member
`result` before the ordinary closing, also after its sheet has closed. A notice
with `result` that is malformed or doesn't match is ignored, and never handled as
an ordinary `ended` notice. For a matching `counted: false`, the device shows a
short explanation once, a general one if it doesn't know the cause. It stays
silent on `counted: true`. After a lost reply, it may send the identical signed
answer again until a matching notice arrives. It never signs anew because of
one. The digest stays that of the answer that settled the request, even if the
same decision is accepted again with another signature.

The verdict is best effort. If none arrives, the device doesn't know whether its
answer counted; it neither retries for that reason nor opens another question.
Connected Devices keeps the latest 16 signed answers of each pairing in memory,
with their digest but without statement, signature or key, and sends their
verdicts again on a new watch with `results`, before the mark
`{"replayed":true}` of a watch that also has `marks`. It passes on and repeats a
verdict for less than 120 seconds after the answer was received, by its
monotonic and its wall clock, and drops it if the wall clock is set back. It also
drops it if the pairing ends, its approval key is removed or replaced, even if
the same key returns, or the service has a new registration of Connected Devices.
A result is never stored on disk. It doesn't change what the service decided,
reopen a request or cause an alert.

A watch with `results` can queue 16 more notices and 16,384 more bytes than the
same watch without it. If it falls further behind, it ends `lagged` as before.

`presence-result/v1` is the local manifest capability with which Connected
Devices asks the service for the verdicts. They arrive as the channel-0 push
`presence.result` on its own registration. Connected Devices accepts one only
for a request that it holds a recent signed answer to, if `device` is the device
that gave the answer, and only the first one. See
`test-vectors/presence-result-v1/` for production-path samples.

#### Full operator reviews

When Connected Devices lists `presence-review-v1` in its authenticated fed-wire
hello on the current ordinary session, a device can open
`callosum.presence_watch {"reviews":true}` to opt in to reviews. It can also
send `{"any_device":true,"reviews":true}` to opt in to both reviews and the
older any-device notices. Review support does not require the other opt-in.
If the hello omits the feature, send `{"any_device":true}` alone for any-device
notices. Check each new session's hello; the `presence-request-review/v1`
manifest capability is only the local daemon's routing signal.

Only a watch that opted in and whose session's fed-wire hello `max_body_bytes`
fits the entire serialized notice can receive a review. Devices opting in
announce at least 131,072 bytes. For an any-scope hold, the last watch's opt-in
and cap are remembered for the current pairing, with the same clearing rules
as the any-device opt-in. A reconnect always checks its own hello cap before
replay, so a connection whose cap is too small receives no notice for that
review. A presence watch can queue up to 41 notices: 32 held, eight
device-route, and the mark after the replay. A review watch can queue up to
6,157,697 bytes to fit a full replay and its mark. Plain presence and other
watches keep the 256 KiB relay queue byte limit. A watch that opts in to `words`
reserves additional queue space for the optional phrase on each request notice,
and one that opts in to `results` for the replayed results.

A review notice is a presence notice without `summary_sha256`, and with
`review`, `review_digest`, `computer_name`, `opened_by`, `scope` and
`remaining_ms`. Scope `any` also carries the existing `any_device: true` and
`request_ref`. Scope `device` goes only to the device whose route raised the
request and has neither member. Its request is never held for an offline
device or sent to another surface. The static key in `computer` still names
the computer; display the label from the pairing, not the informational
`computer_name`.

`review` is the RFC 8785 UTF-8 canonical review, at most 65,536 bytes before
base64url encoding without padding. `review_digest` is its bare lowercase
hex SHA-256, with no prefix. Before delivering, Connected Devices decodes
the review, checks its digest, and checks its `computer_name`, `asked_by`,
`opened_by`, `request_id`, `expires_at_ms` and `summary` against the request.
A device also checks the digest and that the canonical header matches the
notice before displaying or signing it. `summary` equals the canonical
review's title. `remaining_ms` is the milliseconds left on the computer's
clock at send, recomputed on each replay, and is not signed. The device
counts down from receipt and stops when that countdown ends, as described for
`remaining_ms` in [The end of the replay and the time left](#the-end-of-the-replay-and-the-time-left).
A device that also stops at `expires_at_ms` by its own clock still conforms, but
drops an open review if its clock is ahead. The existing `ended` notices close the review too. A wake-up
push, when used, stays a generic alert with no review or summary.

To answer, send `callosum.presence_answer {request_id, statement, signature}`
with these exact RFC 8785 statement members, all strings:

```json
{"answer":"approve","computer":"<64 hex>","device_fingerprint":"<32 hex>","expires_at_ms":"1796687990000","pairing_id":"<incarnation>:<ceremony counter>","request_id":"<32 hex>","review_digest":"<64 lowercase hex>","scope":"any","v":"cortexkit-operator-presence-review-v1"}
```

`answer` is `approve` or `decline`; `scope` is `any` or `device`, exactly as on
the notice. The registered P-256 or RSA approval key and signature encoding
are the same as for the other presence purposes. A signed answer for either
older purpose cannot settle a review, and a review statement cannot settle a
non-review request. The answering device and pairing may send the same unsigned
`{request_id, answer: "decline"}` as before; no unsigned answer can approve.
A late signature from the request's device and pairing gets
`fed_presence_expired`. It never settles the request.

Connected Devices returns `presence.review_answer` with `request_id`,
`review_digest`, and `outcome`. A decision has `outcome: "verified"` or
`"declined"` and the answering fingerprint in `device`. An unavailable
result carries a reason instead: `bad_request` for an invalid canonical
review, digest or header; `review_unsupported` when an eligible device has an
open watch but none can show the review, because it did not opt in or its cap
is too small; or `not_connected` when there is no reachable watch for that
route or no eligible any-scope device to hold the request. The existing expiry
reason is `timed_out`.
Review bytes are held only in memory and neither they, the summary, nor
the digest are written to logs or audit records. See
`test-vectors/presence-review-vectors-v1.0/` for production-generated samples.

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
While callosum still starts, the answer is `fed_not_ready`, and when its store can't
be read, it is `fed_target_unavailable`, as for `callosum.paired_devices_read`. Both
are temporary. A list that couldn't be read is never answered as an empty one. A
missing row never means that a computer was removed.
If filtering leaves no kinds, `key_record` is omitted rather than sent empty.
Generated responses and the not-ready refusal live in
`test-vectors/peer-keys-v4/cases.json`.

`callosum.peer_keys_watch` uses `delivery: "watch"`. On open it emits the same
complete body as `callosum.peer_keys_read` for the opener. It checks again after
committed key-record and roster changes, with a slow fallback, and emits only
when the filtered bytes differ from the last body sent. Updating a key the
opener cannot read does not emit if the opener's snapshot is unchanged. If
peer runtimes are not ready, the watch returns the same `fed_not_ready` refusal
as the read. When a later read of the store fails, the watch ends with
`fed_target_unavailable`, and the reader subscribes again. Generated watch samples live in
`test-vectors/peer-keys-watch-v2/cases.json`.

## Local hub discovery and choice

Only `reserved:ckbus` can call `callosum.hub_read` or open `callosum.hub_watch`.
Both take exactly `{}` or `{"resume_hub":true}`; any other value or extra member
gets `fed_bad_request`. From ck-bus 0.13.116, the bus sends the opt-in on both
operations when Connected Devices advertises `hub-leave/v1`. It applies only to
that read or watch. Normally the watch emits a complete body on open and whenever
the projection changes:

```json
{"hub":null}
{"hub":{"source":"peer","fingerprint":"0123456789abcdef0123456789abcdef","spki_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","generation":"3","candidates":[]}}
```

The hub is null if no choice or a cleared choice is held, the chosen computer is
unpaired here, removed from the account by an account-signed tombstone or missing
in the account's current device list, or
another computer was chosen and its pin is not known. When this computer is the
hub, `source` is `self`, and the choice shows even
before its pin is known, with `spki_sha256` omitted: ckbus sets up the hub only
after it reads that choice, and the pin exists only after that setup. `candidates`
is always empty: a hub listens only on its own computer, and ckbus reaches another
computer's hub through a [leaf bridge](#leaf-bridges-callosumleaf_bridge_open).
Earlier versions listed the hub computer's addresses there; a reader ignores them.
The hub's TLS public-key pin (the SHA-256 of its SubjectPublicKeyInfo) is the
authority. These ckbus-only operations report the usable hub, not conflicts or
unpaired choices. Direct callers find the same `hub` plus the optional
`hub_conflict` and `unpaired_hub` information in `devices_read` and
`devices_watch`.

After [leaving](#cancelling-an-unfinished-join-hub-leavev1), this computer uses
its own hub. The retained shared choice is not followed or advertised, and this
computer does not serve leaf bridges for other computers. Direct device reads,
the CLI, the key book and `hub_move_read` use the effective local role without
waiting for the bus, and don't expose `resume_hub_id`.

While finalization is outstanding, an opted-in read or watch can show this
computer's own hub only after a pinned `ckbus.own_hub_read {}` on the current bus
registration confirms the saved own hub ID for this detachment. A read before
the check succeeds returns retryable `fed_not_ready`, not `{"hub":null}`. An
opted-in watch, including an already open one, stays open without sending a row
until the check succeeds or finalization is saved; it sends the state it then
reads. The pending row has `source: "self"`, this computer's `fingerprint`, the
saved local `generation` text, `candidates: []`, and `resume_hub_id`, a 64-character
lowercase hex hub ID. If this computer's private pin is known, the row also has
`spki_sha256`. For example, before the pin is known:

```json
{"hub":{"source":"self","fingerprint":"11111111111111111111111111111111","generation":"007","candidates":[],"resume_hub_id":"2222222222222222222222222222222222222222222222222222222222222222"}}
```

The bus must resume the saved hub, not create a replacement. The pending row
can be sent even if this computer was removed from its account, so it can
finish returning to its installed hub. Once finalization is saved, the row
omits `resume_hub_id` and keeps the generation byte for byte; the ordinary
account removal rule applies again. Opt-in changes no row outside the pending
phase.

Requests with `{}` don't get a pending row, even after the bus check succeeds:
a read or a newly opened watch returns `fed_not_ready`. An already open watch
with `{}` ends with error code `lagged` as soon as it reads a different local
role revision, even if a leave has already finished between reads. Losing the
bus registration invalidates its check and ends the stale watch as `lagged`.
Open a new watch on the new registration; pending rows require a new check.

Direct callers choose with `callosum.hub_set {"fingerprint":"<32 hex>"}`,
`{"self":true}` or `{"clear":true}` (exactly one selector). A target must be this
computer or a currently paired computer-class peer. By default, unless a `self`
exception below applies, the operator must confirm
`Make "<computer name>" the main computer for all your computers?`, or
`Go on without a main computer? Your computers then don't stay in sync.` for clear, using the same prompt and typed
confirmation fallback as sharing: when the daemon reports that this platform
has no prompt, the trusted Direct app's own confirmation counts as the operator
act. There is no confirmation token in the request. With
`/devices/confirm_hub_change` set to `false`, an ordinary choice or clear skips
only confirmation. This setting is read once per request; changing it can't
answer an open question. Setup's `only_if_lone` form, which chooses this computer
only while no hub choice and no paired computer exist, keeps its own checks.

Rejoining another computer's hub and leaving it each require a fresh yes to
their own question. Neither uses the setting or the Direct app fallback. The
`choose_computer_hub` phrase uses `rejoin` or `leave` with the verified pairing
name as `target`, or `rejoin_unnamed` or `leave_unnamed` without `target` when
the name is missing or withheld. These questions say that your other computers
don't change.

The questions that start this computer's own shared state also require a real
yes. `start_own_main_computer` takes no values. `cancel_join_and_go_on_alone`
takes `choice: "named"` with `target` of type `name`, or `choice: "unnamed"`
without a target name. Both say, "Permissions for all your computers stop here
until you confirm them again."

`{"self":true}` skips confirmation and admission on the first standalone
bootstrap. The write transaction checks that there is no hub choice (not even
a cleared choice), computer pairing record, detachment, leave intent, move key,
notification or null binding. Computer records still awaiting verification or
marked as removed count; phones, simulators and desktop apps do not. Importing
trust data can remove the shared choice without making this computer new. If
the standalone check fails, the choice requires the ordinary path. If this
computer is already the hub, `{"self":true}` is a no-op; the `fingerprint`
selector still requires confirmation by default, except while detached. An
outstanding leave refuses either selector before the no-op check.

Setup and upgrade use `{"self":true,"only_if_lone":true}` to avoid promoting
an existing fleet member. It never prompts. In the same transaction as the
write, it makes the standalone check above. If this computer is already the
effective hub, it returns `{}` without writing, unless a leave is outstanding.
Otherwise, if it can't bootstrap, it returns `fed_hub_confirmation_required`
without writing. `only_if_lone` is valid
only as `true` with exactly `self: true`; all other uses return `fed_bad_request`.

Right after a pairing, `{"fingerprint":"<32 hex>","after_pairing":true}` can join the
other computer without a question, because the person has just confirmed the
pairing. For a first join, all of this must be true:

- A person confirmed the pairing with exactly this computer here, by the code
  that both computers showed, less than five minutes ago. A computer that came
  through an introduction (fed-wire §3.12) doesn't count.
- This computer is still its own hub by its very first choice.
- No other computer has joined it.
- The other computer has announced that it is its own hub. If it has announced
  nothing yet, or uses a third computer, a person decides.
- The pairing that the person confirmed is the one that exists now. A computer that
  was unpaired and then came back through an introduction doesn't count.
- This computer's safety level is known and isn't Locked. At Locked only the
  Alfonso app may change the hub, and the question is what checks that.

For a first join, Callosum can't tell whether this computer has a Fonso, project or
workspace of its own. A caller sends `after_pairing` only if it has checked that there is none.

The same request can recover a main computer that started anew with a different
fingerprint. The current choice must name neither this computer nor a verified
paired computer here, and the same recent pairing and safety checks apply. The
newly paired computer must announce itself as its own hub in a live hello, without
being detached, and both choices must have the same `spki_sha256` pin. The move
requires the ordinary admission from Fonsos and Projects and retains that pin.
Connected Devices also tries this move on its own when the hello arrives and
retries a temporary refusal while the pairing is still recent. When the computers
agree again, the old unpaired choice and the conflict clear. With no matching pin
or no recent pairing, a person must still choose.

`{"self":true,"after_pairing":true}` steps back to this computer. It goes through
only if this computer has just joined the other one in this way, that is, with
`after_pairing`, the other one names this computer as its hub, the same five minutes
of the same pairing haven't passed, and the safety level isn't Locked. A choice that
a person confirmed is never taken back without a question. Two computers that join
each other at the same moment need the step back: one of them takes it.

`after_pairing` never prompts. If the pairing doesn't cover the choice, the answer is
`fed_hub_confirmation_required` and nothing changes; the caller can then ask in the
ordinary way, without `after_pairing`. Outside a detachment, at the safety level
Locked or if the level can't be read, that is the answer before checking for an
unchanged choice. While detached, choosing this computer is a no-op even at Locked;
choosing another computer with `after_pairing` requires confirmation instead.
`after_pairing` is valid only as `true` with exactly one of `fingerprint` and
`self: true`; all other uses return `fed_bad_request`. A Connected Devices that takes
it has `hub-set-after-pairing/v1` in its manifest's `capabilities.provides`. An older
one refuses it with `fed_bad_request`.

A refusal leaves the choice unchanged. A missing confirmation is refused as in
[Why a confirmation is missing](#why-a-confirmation-is-missing). At the Locked safety level the daemon
refuses without prompting (`operator_presence_unavailable` with reason
`app_only`); that refusal is `fed_operator_app_only`:
`This computer's safety level allows this change only from the Alfonso app.`
An ordinary accepted change writes the next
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
while its pin is missing. After a ckbus registration change, or after this
computer becomes the hub, a read that leaves the pin missing is retried after 1,
2, 4, 8, 16 and 32 seconds, because ckbus may not have set up its hub yet;
otherwise, and after those retries, a missing pin is read every 60 seconds. If Callosum cannot read its stored
hub state, it retries that read after 60 seconds or sooner on a catalog change
or hub update. The ckbus operation returns `{spki_sha256, leaf_port}`, the SHA-256 of the
hub's TLS public key (its SubjectPublicKeyInfo) and the local port ckbus
listens on for leaf links, or `{"hub":null}`. An absent module or operation means no pin yet, not a health
failure. A failed read retains the last known pin, if any; only an explicit
`{"hub":null}` withdraws it. While detached the pin belongs to this detachment
alone; updates neither change the shared choice nor advance the generation.
ckbus can move its hub to another port while it
runs, so Callosum also reads the operation for each leaf bridge, before it
connects to the hub, and waits up to 2 seconds for the answer. The hub announces its pin in its authenticated hello
(§6 of fed-wire), and only its own session can withdraw the pin held by a peer.

`reserved:ckbus` also calls `callosum.account_pin_read {}` to obtain
`{"account_id":"…","account_signing_key":"…"}`: the account and signing key
pinned by this computer's verified enrollment, never a newly fetched key.
Without enrollment it refuses `fed_not_ready`. `account_pin_read`, `hub_read`
and `hub_watch` are local and bus-only; other callers receive `fed_not_authorized`
before params are parsed.

### Changing the main computer while no Fonso moves: `hub-move/v1`

While Fonsos live on several computers, one that moves during a change of hub
could end up on neither side. With activation enabled (since Connected Devices 0.1.25),
`callosum.hub_move` and
`callosum.hub_set` both ask the local Fonsos and Projects (`entorhinal`) to admit
the change, including `after_pairing` and `clear`. Only existing no-ops and the
first standalone bootstrap skip admission. `hub-move/v1` in Connected Devices'
`capabilities.provides` advertises the two move operations; it doesn't say that
Fonsos and Projects is available or supports target-aware admission right now.

`callosum.hub_move_read {}` returns this computer's effective choice, also if that computer can't
be used from here, and also while Fonsos and Projects isn't running:

```json
{"shown_main":"<64 hex>","fingerprint":"0123456789abcdef0123456789abcdef"}
```

`fingerprint` is absent without a choice and after a cleared one. While detached,
the effective choice is this computer, not the retained shared choice. `shown_main` names
exactly this choice. Callers pass it back and don't take it apart. It is the lowercase
hexadecimal SHA-256 of the RFC 8785 JSON of

```json
{"computer":"<own fingerprint>","fingerprint":"<fingerprint or null>","generation":"<generation text>","kind":"computer","set_by":"<fingerprint or null>"}
```

`kind` is the one of the shared choice, `none` for a cleared one. For a shared
choice, generation is its decimal number as text. Without any choice `kind` is
`absent`, with generation `"0"` and `fingerprint` and `set_by` both `null`.
While detached, `kind` is `computer`, `fingerprint` equals `computer`, `generation`
is the saved local generation verbatim, and `set_by` is `null`. A private role revision
advances on leave and rejoin. Include it as `role_revision` in decimal text unless it
is zero. A token read before a leave stays stale even after a restart or a
rejoin to the identical shared choice. The token also differs between
computers, so never compare the values of two of them.

For `computer` `11111111111111111111111111111111`, a shared choice of
`22222222222222222222222222222222` at generation `"3"` set by that same computer gives:

| State | `generation` | `role_revision` | `shown_main` |
| --- | --- | --- | --- |
| Before leaving (revision zero) | `"3"` | omitted | `6553b1c4ab10e6c090677daaafe8d60a2e44fc2c8861cc1e0726e2af75858db1` |
| Detached with a saved generation of `"007"` | `"007"` | `"1"` | `3e6e07b8d7d295a8ebee683a23f124f650548121f1365caa8f0641a6eeb0d6b4` |
| Rejoined to the identical shared choice | `"3"` | `"2"` | `d6fd66d89266338ed6a08c14732d720e512d53678af8df74e2d5dfac40706efd` |

`callosum.hub_move` takes exactly two members: `shown_main`, and either
`"self":true` or `"fingerprint":"<32 hex>"`. The named target must be an eligible
paired computer, or this computer. `hub_move` takes neither `clear` nor
`after_pairing`; `hub_set` takes no `shown_main`. For both operations after
authorization and parameter checks:

1. An outstanding leave takes precedence, even over a no-op. An intent that
   still needs aborting refuses with `hub_leave_aborting`; an unknown commit or
   a finalization not known saved refuses with `hub_leave_pending`.
2. A stale `shown_main` is refused with `hub_choice_changed`, even for this
   computer while detached. The choice and role revision are checked again
   before admission starts and in the transaction that commits the choice.
3. While detached, choosing this computer returns `{}` without a question,
   admission or write, even at Locked or if this computer was removed from its
   account. `clear` is refused with `hub_detached`, and `after_pairing` for
   another computer with `fed_hub_confirmation_required`. A rejoin requires
   activation and the target's current announcement, as described below.
4. The usual eligibility, safety and no-op checks still apply. Outside a
   detachment, `hub_move` to the current main computer and `hub_set` with `self`
   or `after_pairing` for the current main computer are no-ops after those
   checks. An ordinary `hub_set` by `fingerprint` for the current main computer and
   every `clear` (even repeated) take admission and write a new generation.
5. Before `clear` checks for this computer's bound machine ID, it tries to
   settle any earlier uncommitted key or unacknowledged notification. If that
   can't be done, or a persistent binding remains unresolved, `clear` refuses
   with `hub_move_held`. With no unresolved state, a missing local machine ID
   is `fed_not_ready` and a failed store read is `fed_target_unavailable`.
6. Before a question, Fonsos and Projects must have `hub-admit-target/v1` in
   its running catalog entry, and the call must be pinned to that registration.
   If not, the answer is `hub_move_unavailable`. With activation enabled,
   **do not fall back to `hub_set`** or retry with the old request shape.
7. An ordinary move or set asks the question described above, unless
   confirmation is disabled or a no-op or standalone exception applies.
   `after_pairing` never asks, and a rejoin always requires a fresh yes. An
   earlier key or notification is settled before admission; `clear` repeats
   its checks after the question. A refusal of the question can therefore have
   settled earlier work for `clear`, but starts no new change.

Callosum saves a fresh random 32-lowercase-hex key before calling
`hub.admit_move {"request_key":"<32 hex>","target_machine_id":…}`. The target ID
is the bound account machine ID, not the pairing key fingerprint. It is the
local ID for this computer or `clear`, and the bound peer ID for a paired
target. For a target without a bound ID, or whose name is withheld because it
announced a contradictory ID, the value is `null`. Only Fonsos and Projects
decides whether the target belongs to the same fleet, from verified active
membership. An explicit `null` is cross-fleet.

If Fonsos and Projects provides `hub-admit-member/v1`, a `hub_move` also sends
`"target_must_be_member": true`. Fonsos and Projects then refuses a target that hasn't joined the
shared list, or whose ID is `null`, with `target_not_joined` and holds nothing.
`target_must_be_member` is absent, never `false`, for `hub_set`, while this computer is
detached and while no main computer is chosen: there, such a target is the
beginning of a join.

If the choice names another computer, but no other computer is paired here,
choosing this computer with `hub_set` or `hub_move` starts its own shared state
when Fonsos and Projects advertises `hub-own-lists/v1`. Verified pairings count
even if the other computer is off or its pairing is held after a restore;
removed, unpaired, revoked and pending computers don't count. The
`start_own_main_computer` question needs a real yes, even when
`/devices/confirm_hub_change` is off. Callosum sends `"own_lists":true` with the
local `target_machine_id` and omits `target_must_be_member`. It saves the mode
with the key and requires a persistent admission. The commit checks the
pairings again in its transaction; if another computer is now paired, it
refuses with `hub_choice_changed` and settles the uncommitted key. Without the
capability the ordinary question and admission rules apply. `own_lists` is
absent for ordinary admissions; it is never `false` on the wire.
If Fonsos and Projects reports `computer_removed`, it is still waiting for the
person to let this computer's Fonsos work again. `join_report_changed` means
there is an open join for which this admission has no current `join_id`. Start
with a new preview and confirmation to cancel it. Callosum does not retry the
refused admission.

The provider admits a move with `{"result":{"admitted":true,"hold_until_ms":<integer>}}`
or `{"result":{"admitted":true,"persistent":true}}`, never both. A timed hold
must still be live at the write; it is not accepted for an unbound target or
when taking over an unresolved persistent binding. `clear` joins no target,
must not take a persistent hold, and sends no committed notification. If the
provider grants it a persistent hold, Callosum aborts that key and refuses
with `hub_move_held`. The commit checks the choice and revision, the target's
eligibility, pairing, name and machine ID again. `after_pairing` also rechecks
its automatic-choice conditions, including the safety level immediately before
the transaction.

`{}` means that the choice was recorded here or that the request was a no-op.
It does not mean that a new hub is already serving or that Fonsos and Projects
has acknowledged the handoff. Ordinary choices propagate later; a rejoin does
not choose a hub for other computers.

An uncommitted key is settled with `hub.cancel_move {"request_key":"<the same key>"}`;
either boolean in `{"result":{"cleared":<bool>}}` settles it. A key saved for
target-aware admission must be settled by a registration that supports that
admission. If admission was provably never sent, or was refused because of
archived Fonsos, only the fresh key is forgotten; there is no hold to cancel.
A lost or malformed reply cannot prove that. If the commit outcome is unclear,
recovery reads the durable state before deciding which call to make. A change
goes on if its caller goes away after the person's yes, and a second change
waits for the first.

A persistent commit replaces the uncommitted key with a saved notification,
never a cancellation. Recovery sends `hub.move_committed {request_key,target_hub_id}`
with a verified 64-lowercase-hex hub pin, or `null` until there is one. An exact
remote pin comes from the chosen computer's current authenticated session,
not a retained choice. Only `{"result":{}}` for the very key and value sent
acknowledges the notification. Before acknowledgment, later selections and
leaves must wait or refuse. After an acknowledged `null`, a move or leave may
proceed subject to its own checks, but `clear` is still held. The same key can
be refined from `null` to a verified exact ID; retries send the saved value,
and only its acknowledgment ends the binding. Acknowledgment records the
handoff, not installation of the hub.

For `own_lists`, `hub.move_committed` sends the present pin, or `null` if there
is none, and retries until acknowledged. Acknowledgment ends the notification
even if the ID was `null`; there is no later refinement for the renewed hub.

A caller that gets no answer reads the present choice with `callosum.hub_move_read`.
It never repeats the change by itself.

| code | meaning |
| --- | --- |
| `hub_leave_aborting` | an earlier leave's abort or the saving of its completion is outstanding |
| `hub_leave_pending` | an earlier leave's commit is unknown or its finalization is not known saved |
| `hub_detached` | `clear` can't withdraw the local role while detached |
| `hub_leave_unavailable` | activation is disabled for a rejoin: "Update Connected Devices before you sync with another computer." |
| `fed_hub_confirmation_required` | the automatic choice isn't covered, including `after_pairing` for another computer while detached |
| `hub_move_unavailable` | target-aware admission is unavailable: "Update Fonsos and Projects before changing the main computer." Nobody was asked or admitted. In reader-only mode, an unresolved null binding can also prevent another selection |
| `hub_choice_changed` | the choice or role revision changed; another computer was paired before a move with `own_lists` committed; or on rejoin the target's current session or announcement is missing, unsuitable or changed. `detail.fingerprint`, if present, is the effective main computer, so it names this computer while detached |
| `join_archived_agents_present` | Fonsos and Projects refused a cross-fleet admission because Fonsos are archived on this computer. The message names up to five when available and asks for them to be restored here; without names it says "Restore the archived Fonsos on this computer before joining another group." There is no `detail`. |
| `join_agent_archived_in_fleet` | Fonsos and Projects refused a cross-fleet admission because Fonsos of this computer are archived in the group being joined. The message names up to five when available and asks for them to be restored there first; there is no `detail`. |
| `target_not_joined` | `hub_move` named a computer whose Fonsos and Projects isn't in the shared list yet: "<name> isn't in sync with your computers yet. Run ck hub join there first." There is no `detail`. |
| `agent_move_open` | a Fonso is moving; wait until it has arrived |
| `backfill_incomplete` | this computer hasn't received everything from the present hub yet |
| `recovery_open` | the computers are still repairing their shared permissions after a split history (since 0.1.25; before, this was `fed_target_unavailable`) |
| `hub_move_held` | Fonsos and Projects holds another change; its refusal can carry `detail.hold_until_ms`, also for `clear`. A `clear` that can't settle an earlier key or notification, would leave a binding unresolved, or gets a persistent admission is refused locally without detail |
| `request_key_reused` | Fonsos and Projects had ended this request already |
| `fed_not_paired` | the remote target isn't an eligible paired computer, or its pairing changed meanwhile |
| `fed_not_ready` | Connected Devices isn't ready, this computer is the target and was removed from its account (except while detached), or `clear` or an `own_lists` move has no bound local machine ID |
| `fed_target_unavailable` | the store or Fonsos and Projects failed, an earlier key or notification couldn't be settled for a choice other than `clear`, or the hold wasn't confirmed, was timed when a persistent hold was required, or expired. This also covers a changed target name or machine ID |

A changed name or machine ID returns `fed_target_unavailable` without a cause.
That includes a machine ID that became known or withheld: "The computer's
identity has changed. The main computer is unchanged. Check it, then try
again." For a refusal with a [cause](#causes), `started: "no"` means the choice
is certainly unchanged (including when admission was provably never sent);
`started: "unknown"` means it may have been written. A rejoin refusal with
`hub_choice_changed` distinguishes a target announcing `hub_detached: true`
(it uses its own hub alone) from a connected target that just announces no
choice. Re-read the current choice before asking again. The new leave-state
refusals, `hub_move_unavailable` and `join_archived_agents_present` have no
`detail`. Unrecognized provider refusals and provider text are not passed on.
Missing confirmation follows [Why a confirmation is missing](#why-a-confirmation-is-missing).
See [`hub-move-v2`](../test-vectors/hub-move-v2/README.md) and
[`hub-set-v5`](../test-vectors/hub-set-v5/README.md) for generated examples.
See [`hub-own-lists-v1-pretag`](../test-vectors/hub-own-lists-v1-pretag/README.md)
for the `own_lists` cases.

#### Rejoining another computer's hub

An ordinary selection of another computer while detached requires a current
authenticated session in which that computer names itself as hub, a fresh yes
to the rejoin question, and admission. If the session or its announced choice
changes or disappears before commit, the rejoin is refused. The commit adopts
the target's exact announced choice and pin, if present, even if its generation
doesn't win against the retained shared choice. It does not publish a new choice
of its own. A separate local generation floor protects subsequent choices made
here from recycling generations seen during detachment.

After rejoining, this computer omits the hub choice from outgoing hellos except
to the chosen hub and to peers that have announced the same hub in a current
pairing on a session started after the rejoin. This suppression survives a
restart or trust import; an automatic choice, no-op, or choice without a real
question does not end it. Only a later ordinary `hub_move` or `hub_set` that
commits after confirmation in its own question ends it. If a target is already
the main computer but isn't announcing its choice to a detached computer, make
an ordinary `hub_set` **on that main computer** by its own `fingerprint` with
confirmation enabled, and answer yes. Choosing `self: true` or moving to the
current main computer just returns `{}` and doesn't lift the suppression. Try
rejoining once the target announces itself as hub. A computer that is itself
detached cannot accept a rejoin.

#### Reader-only deployment

The public versions 0.1.15 to 0.1.24 have activation disabled: they read and finish a
leave that a newer version began, but begin none. With activation disabled, and no new recovery state, ordinary first joins,
moves, automatic post-pair choices and clears take the legacy path from the
start. `hub_move` uses the old timed hold under `hub-move-callosum/v1`, without
`target_machine_id`; `hub_set` doesn't ask for target admission. Nothing falls
back to this path after trying target admission. See the legacy
[`hub-move-v1`](../test-vectors/hub-move-v1/README.md) and
[`hub-set-v4`](../test-vectors/hub-set-v4/README.md) samples.

Saved state still counts. A pending leave excludes selections; new leaves are
disabled but an existing leave can resume. A finalized detachment continues to
project this computer's own hub. The stale-token and detached checks still run:
selecting this computer is a no-op, `clear` returns `hub_detached`, automatic
selection of another computer requires confirmation, and a rejoin is disabled.
Outside a detachment, new admission keys and unacknowledged notifications must
settle before another real selection. If settlement fails, a selection is
refused with `fed_target_unavailable` or, for `clear`, `hub_move_held`. With a
remaining acknowledged null binding, the legacy path cannot take it over:
other selections return `hub_move_unavailable` (update Connected Devices) and
`clear` returns `hub_move_held`. The generation floor and outbound suppression
remain in effect. Activation isn't a user setting.

### Cancelling an unfinished join: `hub-leave/v1`

`callosum.hub_leave {}` takes this computer out of an unfinished join. Normally
it returns to its own installed hub. It keeps pairings and the shared choice unchanged, and does not
move other computers. The operation takes exactly an empty object, checks for a
direct caller before checking params, and is never federated. A caller implementing
`ck hub join --cancel` calls this operation, not `callosum.join_cancel` first or
a change to the shared choice as a fallback.
`hub-leave/v1` in Connected Devices' `capabilities.provides` means the operation
and recovery are supported; it does not mean new cancellations are enabled.

For a new cancellation, Connected Devices does the following in order:

1. Checks for an outstanding leave, activation and a remote choice, and settles
   any earlier move key or unacknowledged notification. It requires the operation
   `ckbus.own_hub_read` in the running bus catalog, `bus-hub-renew/v1` in the bus's
   capabilities (only such a bus tells Fonsos and Projects which hub is chosen) and `hub-leave/v1` in the
   running Fonsos and Projects catalog. Calls use the same pinned registration
   that advertised the operation or capability.
2. Reads `ckbus.own_hub_read {}` for `{own_hub:{hub_id,generation}}` or
   `{own_hub:null}` (see below). When an own hub exists it asks `hub.leave_preview {}` for
   `{"result":{"fleet_id":…, "hub_id":…, "installed_hub_id":…, "join_id":…}}`.
   Fonsos and Projects may omit `fleet_id` when unknown; `null` isn't valid.
   An own hub ID is 64 lowercase hex characters; its generation is text or
   null. The bus can reply bare or in a `result` envelope. Its `ckbus.hub_status`
   must report `hub.id` equal to the selected remote computer's stored pin and
   the preview's `hub_id`, and `hub.generation` equal to the shared choice's
   decimal generation. The named hub may be unreachable (`linked: false`);
   when a hub object is present, its ID and generation must still be valid.
   The preview's `installed_hub_id` must match the local bus record. If the
   selected computer has no usable pin, the bus names no hub or the wrong ID
   or generation, or either preview ID doesn't match, the call returns
   `hub_not_ready` without asking a question.
3. Asks one Verify question, with the verified pairing name, if available,
   even with `/devices/confirm_hub_change` off. It requires a real yes, not a
   confirmation inferred from the Direct app on a platform without a prompt.
   A refusal here saves no leave intent and sends neither prepare nor abort.
   After the person's yes, the work continues even if the caller disconnects.
4. Settles any earlier move again, saves the intent under a random
   32-lowercase-hex `request_key`, and sends `hub.leave_prepare` with that key
   and the exact `join_id`, `hub_id`, `installed_hub_id` and, if present, `fleet_id`
   from the confirmed preview. If `fleet_id` is absent, prepare omits it and the
   intent stores an empty string. The reply must be `{"result":{"reservation_id":…, "installed_hub_id":…}}`
   with the same installed ID; `join_id`, `fleet_id` and `reservation_id` are
   32 lowercase hex characters. No prepare is sent without a confirmed save
   of the intent. If the save is uncertain, it re-reads the store to find out
   whether there is an intent to abort.
5. Proves the hub facts again and compares the saved intent, choice, pairing,
   pin and verified name (including absence) in the commit. A mismatch after
   confirmation returns `join_report_changed`. The commit saves
   the detachment and exact reservation without changing the shared choice.
   The detached role uses the local hub generation from `own_hub_read` verbatim,
   falling back to the shared choice's decimal generation only if the local
   generation is null. It forgets old joined status, keeps the pairings, and
   rotates computer sessions to announce the detachment.
6. Waits for the bus to link to the saved own hub. After a successful pinned
   `own_hub_read` and `hub_status` showing `linked: true` and that exact
   `hub.id`, sends `hub.leave_finalize {request_key,reservation_id}`. Only
   `{"result":{}}` acknowledges finalization; the acknowledgment must be saved
   for that reservation and role revision before it counts as complete.

An intent without a committed detachment is abort-only. Even a refused or lost
prepare must be settled by `hub.leave_abort {request_key}` with the same key.
Only `{"result":{}}` acknowledges the abort, and the intent's removal must be
known saved before another change can start. If the commit outcome is unknown,
Callosum re-reads the store before aborting or finalizing. Once committed, it
retries only finalization with the exact reservation, never an abort.

When there is a hub to return to, `{}` means finalization was acknowledged **and saved** here, or had already been
saved for this detachment. Repeating the operation while an intent or finalization
is outstanding resumes that work without asking a question or starting a new
cancellation. A call that finds an outstanding abort still answers
`hub_leave_aborting` even if it completes the abort; the next call starts fresh.

After commit, unavailable programs or registrations, transient refusals such
as `not_ready`, `hub_not_ready` or `hub_move_held`, a lost or malformed reply, a
bus not yet linked to the saved hub, and a finalization save that can't be proved
keep the leave pending. Callosum retries after 1, 2, 4, 8, 16 and 32 seconds,
then returns `hub_leave_pending` if still pending and retries in the background
on a new registration or at the recovery interval. If the bus has no own hub
record or has another ID, a running program lacks the required operation or
capability, or a program gives a permanent refusal (such as `hub_record_unreadable`
or `caller_forbidden`), the call returns `hub_leave_pending` at once. Those
failures retry only on a new registration of the program or another leave call.

| Code | Meaning |
| --- | --- |
| `fed_not_authorized` | The caller isn't direct |
| `fed_bad_request` | Params aren't exactly `{}` |
| `fed_not_ready` | Connected Devices' runtime isn't ready, or a computer that was itself removed from its account tried to cancel without an own hub |
| `hub_leave_unavailable` | New cancellations are disabled ("Update Connected Devices before cancelling this join."), or the running bus or Fonsos and Projects needs an update |
| `no_join_pending` | No remote choice or no unfinished join to cancel |
| `hub_move_held` | An earlier change of main computer couldn't be settled or Fonsos and Projects still holds the change |
| `hub_record_unreadable` | The bus couldn't read an installed own hub, or it has none and Fonsos and Projects doesn't support the cancellation below |
| `hub_not_ready` | Before asking, the choice's pin or the bus or preview hub facts don't prove the choice; or before the intent, a required program or pinned registration isn't ready or didn't answer in time, or Fonsos and Projects reports that the hubs aren't ready |
| `fed_target_unavailable` | Before the intent, a required program sent a malformed reply, refused this caller or gave an unrecognized refusal |
| `fed_store_error` | The store couldn't be read or a write definitely failed; if an intent had been saved, its abort is complete |
| `join_report_changed` | The confirmed join, hub, choice or verified name no longer matches or can't be proved, or the prepare reply was unusable or lost; if an intent had been saved, its abort is complete |
| `join_not_cancellable` | The join can no longer be cancelled |
| `hub_has_other_members` | Other computers still sync through this computer. The main computer was changed for all of them, so `ck hub move` changes it back, not a cancel |
| `request_key_reused` | Fonsos and Projects couldn't use this cancellation request |
| `hub_leave_aborting` | The intent still has to be aborted or its removal isn't known saved |
| `hub_leave_pending` | The result of saving the intent or detachment isn't known, or the committed detachment isn't known finalized |

Direct verification and missing answers use the existing refusal codes
([Why a confirmation is missing](#why-a-confirmation-is-missing)). Leave refusals
use local messages, not text from other programs, and omit `detail`. Only after
commit may `hub_leave_pending` include `detail.hub_setup_error`, from the pinned
bus's `hub_status`: a single line of at most 512 bytes that `display_safe` leaves
unchanged. Otherwise the code and message stay the same without `detail`,
except that a computer removed from its account receives the same
`fed_not_ready` cause as when it tries to choose itself as the main computer.
See [`hub-leave-v1`](../test-vectors/hub-leave-v1/README.md) for generated
leave, bus-read and detached-hello examples.

#### Cancelling when this computer never had its own hub

Only an explicit `{own_hub:null}` uses this path, and only if the pinned Fonsos
and Projects registration provides `hub-own-lists/v1` and target-aware admission.
An unreadable own hub is still refused. This path requires a remote shared choice,
but no pin for it and no proof from `ckbus.hub_status`. Before asking, Callosum
uses `hub.leave_preview {"own_lists":true}` on the pinned registration to prove
that a join is unfinished. The preview has the usual `result` envelope and must
return a `join_id` of 32 lowercase hex characters. Callosum ignores
`installed_hub_id`. A refusal such as `no_join_pending` or `join_not_cancellable`
ends the request without asking. A cancellation that returns to an installed
own hub still sends `hub.leave_preview {}`.
A computer that was itself removed from its account is refused before the
question and checked again at commit; signing out alone does not count as removal.

The `cancel_join_and_go_on_alone` question requires a real yes and uses the
verified pairing name when available. After the yes Callosum saves the key and
calls `hub.admit_move` on the same registration with `"own_lists":true`, the
local `target_machine_id`, and the preview's `join_id`, without
`target_must_be_member`. The provider checks that exact join is still open and
unapplied when it grants persistent admission. Callosum passes on
`join_report_changed`, `no_join_pending` and `join_not_cancellable`.
It also passes on `computer_removed` if Fonsos and Projects is still waiting
for the person to let this computer's Fonsos work again.
An uncommitted key is settled as a move, with `hub.cancel_move`; recovery never
repeats admission. An `own_lists` move that is not cancelling a join omits
`join_id`.

The commit rechecks the shared choice and saves the detachment at that choice's
decimal generation. It rotates sessions without changing the shared choice or
pairings. There is no reservation and nothing to finalize: `{}` acknowledges
the local commit, and recovery retries `hub.move_committed` with
`"target_hub_id":null` until acknowledged, including after restarts. The bus
reads `source:"self"` without `resume_hub_id` and can make this computer's first
own hub. See [`hub-own-lists-v1-pretag`](../test-vectors/hub-own-lists-v1-pretag/README.md)
for generated examples.

### Leaf bridges: `callosum.leaf_bridge_open`

To reach the hub on another computer, `reserved:ckbus` calls `callosum.leaf_bridge_open {"fingerprint":"<32 hex>"}`.
Callosum opens a leaf bridge to that computer (fed-wire §3.9) and answers

```json
{"port":49152}
```

only after the hub computer has sent `bridge_ready`. ck-bus dials its leaf link
at `127.0.0.1:<port>` and sends its first bytes. The hub connects its leaf port
only after receiving those bytes through the bridge. The hub's TLS runs end to end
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
| `fed_bridge_unsupported` | the ordinary session with the hub is down (then with `detail.reason`, see below) or did not negotiate `leaf-bridge-v1` |
| `fed_bridge_unavailable` | the hub refused, every dial failed, or `bridge_ready` did not arrive |
| `fed_busy` | the hub already has two serving bridges or two pending reverse bridge admissions for this computer |

Callosum tries the hub's direct candidates first. If none connects, it asks the
hub to dial back first when their ordinary session is direct, or tries an
eligible relay pipe itself first when the session is relayed. The hub can dial
back directly in either key order; only the lower-key computer can open a relay
pipe (fed-wire §3.9). The
`test-vectors/leaf-bridge-v1/ops.json` vectors pin these bodies.

While there is no session with the hub, `fed_bridge_unsupported` says why in
`detail.reason`, so that ck-bus can tell a person what to do:

| `detail.reason` | meaning |
| --- | --- |
| `signed_out` | this computer isn't signed in to an account, also after it was removed from one or the account was deleted; it only reaches the hub over a direct connection |
| `peer_away` | anything else; whether the hub computer is off or signed out itself can't be known here |

Treat a missing or unknown reason like `peer_away`. The
[`leaf-bridge-away-v1`](../test-vectors/leaf-bridge-away-v1/README.md) vectors pin
both bodies.

## Local pairing identity discovery: `callosum.paired_devices_read`

The vault requests `{"method":"callosum.paired_devices_read","params":{}}`
to read this computer's serving identity and paired-device identities. This local-only
**query** accepts the daemon-stamped `reserved:claustrum` and `reserved:ckbus` principals. Other or
missing principals, including `reserved:occipital`, receive `fed_not_authorized`;
missing, non-object or non-empty params
receive `fed_bad_request`. Caller fields in JSON convey no authority. A peer
call is refused with `fed_not_exposed`, even when the operation is exposed.

The vault's reply is `{"self":{"static_public_key_hex":"<64 lowercase hex>","membership":"<32 lowercase hex>"},
"devices":[{"fingerprint":"<32 lowercase hex>","class":"phone",
"pairing_id":"<opaque string>","shares":[{"share":"<id>","enabled":false}]},...],
"tombstones":[{"fingerprint":"<32 lowercase hex>","removal_id":"<string>"},...]}`,
with `devices` and `tombstones` sorted by fingerprint. Both arrays are always
present, including when empty (`[]`).
For ck-bus each device contains only `fingerprint` and `class`, never
`pairing_id` or `shares`. Its `tombstones` are identical to the vault's, its
`self` is the vault's without `removed_from_account` or `membership`, and its optional `self_app`
omits the key form and bytes. This view does not wait for ck-bus sharing
declarations to load.
`self.static_public_key_hex` is the X25519 Noise static public key served by
this computer and pinned by peers at pairing. Its computer fingerprint is the
first 16 bytes of SHA-256 over the decoded 32-byte key, encoded as 32 lowercase
hex characters; a typed `fed-computer:<fingerprint>` can be checked against it.
If the serving identity is unavailable, the operation refuses rather than
omitting `self`. If a snapshot would violate the reply contract, the operation
returns `fed_not_ready` instead of sending it.

For the vault, `self` has `"removed_from_account": true` while this computer
[stands outside the shared permissions](#a-computer-that-was-removed-from-its-account)
because it was removed or its work is not confirmed for the current account. The member is `true` or absent, never
`false`. While it is there, the vault signs no fleet records as this computer and
answers `computer_removed`. Otherwise `self.membership` gives the local
[membership value](#noticing-a-removal-while-you-were-stopped). It is never `null`,
never beside `removed_from_account`, and never sent to ck-bus.

Only `reserved:claustrum` also gets `self.confirmed_account_id`, when the account is
known and `removed_from_account` is absent. A sign-out alone doesn't take it away.
The vault keeps this id with the current group, and may give it back as
`confirmed_account_id` on that group in `fleet.list`. It is not diagnostic data:
don't include it in logs, errors, health or problem reports.

For the vault, the reply also has
`"returned":[{"fingerprint":"<32 lowercase hex>","removal_id":"<string>"},...]`,
sorted by fingerprint, when a device that was removed from the account is back. An
entry says that this removal is over: the account let the device in anew afterwards,
and it was paired here again. `removal_id` is the one that `tombstones` showed. The
member is absent when there is no such device, never `[]`. An entry stays as long as
it holds, so a reader that was off misses nothing, and a new removal takes it out
again. Its device is always in `devices` and never in `tombstones`, and a permanent
removal never appears. The removal can come from another account than the present one:
if both computers changed the account since and were paired again, the entry names the
last removal in any of them. A reader that doesn't know that removal has nothing to do.

**Only `returned` ends a removal for the vault,** together with every older removal
of the same device, by the `issued_at_ms` at the front of their ids. That a device
is in `devices` and not in `tombstones` isn't enough: a store put back from an
earlier copy can miss a removal until the account's next device list arrives.

Class is `phone`, `sim`, `app` (a paired desktop app), `computer`, or `unknown` for an
unclassified roster entry. Readers must accept a class they don't know. Class
and fingerprint use the same derivation as the `fed-<class>:<fingerprint>` route
harness. Only effectively verified peers appear: pending, revoked, suspended,
dissolved and tombstoned peers are excluded, including durable and transient
tombstones. Roster eligibility, class and pairing stamp are read from a fresh
store snapshot on every request, without waiting for the roster poller; an
unpair is reflected on the next call. No result is cached.

`tombstones` is the vault's source of account removals for epoch rotation. A
local unpair only removes a device from `devices`; it does not create an account
tombstone. Neither does a device list that doesn't name a device any more: the
device leaves `devices` with it, and is back once the account lists it again under
the same enrollment. The tombstone list is independent of device class, pairing eligibility
and presence in the roster. It includes one entry for every public key the
store's admission predicate currently considers tombstoned. A key drops out
once a rendezvous-signed re-enrollment (`docs/rdv-wire.md`) raises the key's
supersession watermark above the highest supersession generation among its
tombstones; a key with a tombstone that has no supersession generation never
drops out. Roster eligibility, account tombstones, ceremony counters and sharing
approvals are read from the same fresh store snapshot. A re-pair cannot mix the
old `pairing_id` with the newly reset switches.

`removal_id` in `tombstones` and `returned` is built only from immutable tombstone
payload fields:
`<issued_at_ms>:<supersession_generation>:<generation>`, where the last field
is the revoke generation. The account service sets the time, so it is the same on
every computer, and a reader may compare it. A tombstone without a supersession
generation uses `<issued_at_ms>:permanent:<generation>`. It never depends on stored JSON bytes,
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

Only the vault (`reserved:claustrum`) receives `own_apps`, and only when it is
nonempty. It is an array in the top-level reply (or watch notice), never a key on a
`computer` row. For example:

```json
{"own_apps":[{"computer":"<32 lowercase hex>","pairing_id":"<opaque id>","approval_key_fingerprint":"<64 lowercase hex>","approval_public_key_b64url":"<unpadded base64url>","approval_key_form":"p256_sec1","fleet_records":true,"fleet_since_ms":0}]}
```

`computer` and `pairing_id` identify a `computer` row in the same snapshot.
`approval_key_form` is `p256_sec1` or `rsa2048_spki`. These keys are for records
only. If the same key also counts through a paired app, read both bindings from
that snapshot and use the earlier of their eligible times. Each binding can end
independently. Removing the paired app records the removal as usual, but a
surviving `own_apps` binding keeps its original start time. A removal cuts off
earlier signatures only when no binding continued through the removal.
Older vaults can ignore the top-level member and still read the other rows.

Every `phone` row of the vault's view carries `attested_by`: which accepted proof
of the genuine app counts for this phone now. No other row and no row of the
ck-bus view has it.

| `attested_by` | meaning |
|---|---|
| `"app_attest"` | an iPhone's App Attest key from a release build |
| `"android_key"` | an Android phone's attested key |
| `"none"` | no proof counts: none was sent, or it waits for Google's list of withdrawn keys, was refused, was withdrawn later, or comes from a development build of the iPhone app |

The value comes from the check that this computer made and stored, never from
what the phone says about itself, and is read from the same snapshot as
`pairing_id` and the approval key. With `"none"` the kind of the phone is not
known. The member is always written, so a phone row without it comes from an
older version. An Android phone has one approval key, so for `"android_key"` the
vault accepts only the key on this row; an iPhone registers a second key with
the vault itself. For `"none"` the vault accepts neither a new nor a replaced key.

A vault `phone` row carries `direct_pairing: true` only when this computer
recorded a successful direct QR/code pairing for the phone's static key and
current ceremony counter. It is read in the same snapshot as `pairing_id`,
`attested_by` and the approval key. It is absent, never `false` or `null`, when
the ceremony isn't proven, on other device classes, and in the ck-bus view.
An attest-only window or a remote grant cannot supply this fact. It is not
backfilled for pairings made by older versions and is not included in trust
backups. A new pairing, unpairing, or loss of the roster class or trust clears
the old evidence. The fact does not say the phone is attested or eligible, and
it does not grant any permissions or enable transfer.

A `reserved:claustrum` `phone` or `app` row with a registered approval key
carries six members together: `approval_key_fingerprint`, `approval_key_source`,
`fleet_records`, `fleet_since_ms`, `approval_key_form`, and
`approval_public_key_b64url`. All six are absent when there is no key for the
current pairing, on other classes (including `computer` and `sim`), and on all
paired device rows in the `reserved:ckbus` membership view. The key and pairing
id are read from the same snapshot. `approval_key_fingerprint` is the SHA-256
of the exact stored key bytes, as 64 lowercase hex. A phone row carries the
phone's own registered approval key, with `approval_key_source: "self"`. Only
an `app` row can have source `"vouched"`, for a key a trusted computer registered
for the device.
`fleet_records` says whether the key qualifies for fleet-wide
approvals here. A self-registered phone or local desktop key qualifies. A
vouched key qualifies only while its confirming computer is still verified
and allowed to approve desktop apps here. `fleet_since_ms` is the Unix time
in milliseconds when this period of eligibility began, or `null` when it is
not eligible. A registered `callosum.consent_key_status` reply carries these
same two fleet fields, without changing its existing fingerprint or pairing id.
The phone status samples are in `test-vectors/config-consent-v6/`.

`approval_public_key_b64url` is the exact stored key, encoded as unpadded
base64url. The decoded bytes must match `approval_key_form`: `"p256_sec1"` is a
valid 65-byte uncompressed SEC1 P-256 point, and `"rsa2048_spki"` is canonical
294-byte RSA-2048 SubjectPublicKeyInfo DER with exponent 65537. Only
`"p256_sec1"` is allowed for phones. Each vault checks the SHA-256 of the decoded
bytes against `approval_key_fingerprint` and uses the Connected Devices copy
of the key to verify device-signed fleet records, rather than relying on its
own key registration.

Both callers receive the optional top-level
`self_app` when this computer's own desktop has registered a key. For the
vault, `self_app` carries the same six members with either key form,
`approval_key_source: "self"`, and `fleet_records: true`. For ck-bus it retains
only `approval_key_fingerprint`, `approval_key_source`, `fleet_records`, and
`fleet_since_ms`. This is not a paired device or a route; it never appears in
`devices`. The same rules apply to complete watch notices.

Trust import deliberately leaves ceremony counters at their existing non-NULL
default `0`, and the imported sequence may later repeat an exporting store's
counter. Import mints a fresh store incarnation, so neither that imported row
nor a later re-pair can reuse an earlier store's pairing id. Legacy rows without
a recorded ceremony stamp likewise use their store incarnation with counter
`0`. Consumers compare a recorded `pairing_id` with the device's current id by
equality. **Any change**—a re-pair or a trust restore—means a new
pairing identity. Generated request, response and refusal vectors live
in `test-vectors/paired-devices-v10/cases.json`, including the ck-bus view,
approval key registration, vouch, replacement and removal notices for desktops
and a paired phone, phones with each kind of proof, this computer's removal
from its account and its membership change, and the return of a removed computer.
Earlier versions remain unchanged.
The separate `test-vectors/paired-devices-v11/cases.json` recordings show direct
and unproven pairings together, in vault and ck-bus reads and watches.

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
set changes (including a new removal or its supersession). For the vault, one also
follows when `self.removed_from_account` appears or ends, or `self.membership` changes.
A change to `direct_pairing` is also visible in the vault's snapshots.
A serving identity change or a change to the approval keys visible to the caller also produces a
snapshot. The inventory is re-read off the async workers when a roster, tombstone,
registry, approval-key, sharing-switch or catalog change, or this computer's
removal from its account or its return, is reported,
and at least every 30 seconds while the watch is open, for changes made by
another process; notices are at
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

A computer that was away for longer than the account keeps a removal for it gets
only a device list without the removed device. If that device is a computer paired
here and no removal of it is stored, the same event goes out with a `removal_id` of
the form `absent:<text>`. If the removal arrives after all, it sends an event of its
own. So a reader can get two events for one removal, and it goes by `fingerprint`
and what it knows about that computer. `removal_id` is good only for dropping
repeats, never for reading it. Readers ignore members they don't know.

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

## Fleet permission records: guard contract

Declare `{"fleet-guard/v1":{"kinds":[...]}}` in your manifest's `role_declarations`.
Use the signed kind names `fleet-grant/v1`, `fleet-revoke/v1`, `fleet-deny/v1`,
`fleet-deny-lift/v1` and `fleet-setting/v1` for the kinds you handle. Connected Devices uses the live, nonce-verified module
registration. Your module id must match the record's `issuer`.

Verify each container with `cortexkit-fleet-records` 0.2.3 or later. Earlier versions
refuse denies and lifts, and versions before 0.2.2 also refuse the grants of a card
whose device signed all of them at once (`signature-list/v1`). Connected Devices passes both forms on unchanged. It
pre-filters for delivery but does not decide which permissions to apply. Check
that `issuer` and a setting's `subject.guard` name your module. Persist the
effect, exact container bytes, whether the record has been applied before, and
the obligation to report in one transaction. Keep enforcement history,
including removals and replacements, in your own store.

### Records on the hub

Each record has one key in the hub's `fleet-records` bucket:

| Key | Record | Signed by |
| --- | --- | --- |
| `grant.<id>` | A permission. | a device |
| `revoke.<id>` | Ends permissions. | a device or a computer |
| `deny.<id>` | A "Don't allow": forbids what its payload describes, on the computers it names. | a device or a computer |
| `lift.<id>` | Ends 1 to 64 denies, each of them whole. | a device |
| `setting.<subject>` | A setting. A newer one replaces it. | a device |

Connected Devices never deletes a record. A deny has no expiry, so it and its lift stay
for good, as a revoke does, and a computer that was off for a month gets all of them.
A deny signed by a computer still counts after that computer has left. A lift signed by
a device that was removed later still counts, too; one signed at or after the removal
doesn't.

The person can make another computer the main one, and its bucket starts empty. So every
Connected Devices keeps each revoke, deny and lift of its group that it has seen on a hub,
also one that names only other computers, and puts back what the current hub lacks. It does
so after each complete reading of the bucket, before it asks its guards for the records that
they hold (`fleet.records_held`). A container under the same key is left as it is. A record
with a wrong signature isn't kept. One whose signer isn't known here is, up to 256 for each
group, because another computer may know the key. Grants aren't kept in this way.
Leaving the group clears these records, a removal from the account doesn't, and a trust
backup doesn't carry them.

For each `setting.<subject>` key, Connected Devices keeps the winning container it has seen
for the group. The higher generation wins, then the greater record ID, compared by bytes,
then the greater digest of the canonical record. The time does not decide. A removed setting
is a record under the same key and follows the same order. A container that this computer
can't verify is kept only if no verified one is kept for that key. The computer keeps up to
256 such settings for the group and checks them again when it learns a signer's key.

After a complete reading, Connected Devices puts back a kept setting if the hub has no entry
for its key. It replaces an entry only if it can verify its own container and that container
wins against the entry it read. It uses the revision it read for the write. If the revision
has changed, it tries again on a later pass. It leaves an entry it can't read alone. This work
does not affect `fleet.records_caught_up`. Connected Devices does not do this work while the
computer is outside its account. Leaving the group clears the settings it kept. A trust backup
does not carry them.

A Connected Devices that carries denies and lifts has `fleet-deny/v1` in its manifest's
`capabilities.provides`. An older one doesn't deliver either
kind until it is updated.

### Operations your guard serves

Admit only `reserved:callosum` on your local management surface:

| Operation and parameters | Result |
| --- | --- |
| `fleet.record_deliver {container_b64url}` | `{}`. Delivery is at least once. Report the answer separately and return the same answer on redelivery of the same record id and digest. Revokes, denies and lifts come before grants, and a deny before its lift. A lift comes even if its deny isn't here yet, and again with the deny when that arrives. If a call goes unanswered, your deliveries pause for 5 seconds, doubling to 10 minutes while that lasts. |
| `fleet.record_shown {container_b64url}` | `{}`. The original, locally unchecked grant container, for display only. Do not report a result or list it in `fleet.records_held`. See [Records that this computer can't check](#records-that-this-computer-cant-check). |
| `fleet.records_held {cursor?}` | `{containers_b64url: [...], next_cursor?}`. Page through grants still in their delivery window and all held revokes, denies and lifts, preserving the original container bytes. Connected Devices puts back the ones that a hub has lost. |
| `fleet.records_caught_up {through, fleet_id, request?}` | `{}`. `through` is the record bucket's cut revision, and `fleet_id` is the fleet that cut belongs to. Act on it only after processing all earlier deliveries, and only when `fleet_id` is your current fleet: a fleet change can race a caught-up already in flight, and a caught-up for another fleet ends nothing. Ignore a caught-up without `fleet_id`. Connected Devices waits until you have answered the cut's revokes, denies, lifts and settings addressed here, and until no revoke or deny issued in your name is held for an unknown signer. Lifts have two exceptions, described below. Another guard's records don't hold yours up. On a computer that was removed from its account it isn't sent, and after the return it waits for the other computers ([When "caught up" comes after a removal](#when-caught-up-comes-after-a-removal)). `request` is the name of your newest `callosum.fleet_resync` that this answers, and is absent if that had none. If the bucket is unreachable, keep restored fleet grants suspended. |

A lift holds up "caught up" less than a revoke or a deny does:

- `waiting` with `deny_unknown` counts as your answer to a lift. The deny may name only
  other computers, and then it never comes here.
- A lift that Connected Devices holds back (`signer_unknown`, `issued_in_future`) doesn't
  count. A lift signed after its device was removed is held for good.

The reason for the difference: without a lift the deny stays in force, so going on is
safe. Without a revoke or a deny, something could be allowed that the person has
forbidden. "Caught up" therefore doesn't mean that every lift has taken effect. Until it
has, `callosum.fleet_record_status` shows it as `waiting`.

A guard that doesn't declare `fleet-deny/v1` or `fleet-deny-lift/v1` isn't sent records of
that kind. It isn't told that it is caught up while there is one for it here.

A computer with a newer version can write a record in a form that this version of
Connected Devices can't read. If its key begins with `revoke.` or `deny.`, no guard on this
computer is told that it is caught up while that record is on the hub, because nobody can
tell whom it is for. Health says so with status `ok`. A record of any other unknown kind
holds up nobody. A refused container counts here only if its form is the reason and there
is no genuine record under the same key.

#### Catching up after a permission recovery

While a fleet is on hold, Connected Devices does not send `fleet.records_caught_up`.
On release, ask a fresh, named `callosum.fleet_resync` without `hold` after receiving
the authoritative key book without `hold`. A request sent during the hold or before
that book was emitted does not qualify. An acknowledgment's request name is not a
release question. Act only on a reply for your current fleet and current question, even
if you return `{}` for a reply you ignore.

Each released guard owes a fresh catch-up for that fleet. Connected Devices remembers
the registration that was sent the release book, up to 64 earlier question names, and
the newest qualifying question. It can resume that question after a restart on the same
registration. For each qualifying question it reads a fresh hub snapshot after the question and
successfully delivers the guard's records again to that registration. Neither an earlier
delivery nor a delayed `fleet_report` stands in for a new delivery. In active mode the
first successful reply for the current question settles the debt. In reader mode an
open debt gets no `fleet.records_caught_up`, even with the hub online. If you go back
to the reader with an open debt, shared permissions stay paused for that guard in
that fleet until the newer version is installed again and the guard catches up.
After the debt is settled, subsequent questions for that guard in that fleet still
require their own online pass, including in reader mode.
After recovery the guard needs the hub to catch up: the person's choice to use shared
permissions [after returning to the account](#when-caught-up-comes-after-a-removal)
does not lift this rule when the hub is unavailable.

### Records for other computers

A record that names only other computers has no effect here, so your guard doesn't get
it. If you show the person which permissions their other computers have, list
`fleet-guard-others/v1` in the `capabilities.provides` of your manifest. You then also
get the grants and revokes in your name that don't name this computer, with the same
`fleet.record_deliver` call:

- **They come last.** First you get everything that counts here, then
  `fleet.records_caught_up`, then these, revokes before grants. While something else
  holds up your "caught up", they come before it. It never waits for them and says
  nothing about them.
- **Which computers a record names** stands in the record (`computers`). Keep these
  records apart from those you enforce: such a grant allows nothing here.
- **Answer the call with `{}`** and don't report a result. A report about one is
  refused.
- **You get each one once** for each start of your module, and again after
  `callosum.fleet_resync`. After an error it comes again ten minutes later.
- Connected Devices has checked the signature. A record whose signer isn't known here
  comes once the signer is.
- Denies and lifts for other computers aren't sent, and in `fleet.records_held` you name
  only records for this computer.

### Records that this computer can't check

If your guard lists `fleet-guard-shown/v1` in `capabilities.provides`, it can get
`fleet.record_shown` for a grant in its name even when this computer doesn't know
the signer's key. This is a separate operation: **a shown grant allows nothing on
this computer**, even if it names this computer. Keep it apart from checked grants.

A shown grant must be well-formed and canonical, belong to the current group, and
be under its own grant key. A listed computer that is paired here, other than this
computer, must have reported `applied` or `applied_overridden` for exactly the same
record id and digest, signed with a current key. Fleet-wide grants are refused by
the grant verifier and are never shown. The grant's `deliver_until_ms` limits first
application, not display: a permission that still counts elsewhere can be shown
after that time. A checked copy under the same grant key takes precedence. A
checked revoke that cancels the grant id suppresses all digests of that grant. No
shown grants are sent to a computer outside its account.

Use `callosum.fleet_record_status` for the state of the same id and digest. Show the
grant under the other computers whose row says `applied` or `applied_overridden`,
never under this computer. Names in the grant are unchecked: clean them before
display, just as you clean names from a paired computer. A compromised paired
computer can falsely claim that it accepted a grant that names itself; that claim
still allows nothing here.

Shown grants come after other deliveries and never hold up
`fleet.records_caught_up`. A guard gets a shown copy once per module start and
again after its `callosum.fleet_resync`. An error pauses only this operation for
that guard for ten minutes. Each pass considers only the newest 256 eligible grants
by `issued_at_ms`; keep at most the newest 256 shown copies yourself. If the signer
becomes known and `fleet.record_deliver` brings the same id and digest, drop the
shown copy and judge the delivery from scratch. Reports about shown copies are
refused, and they do not belong in `fleet.records_held`.

To take back a shown grant, use `callosum.fleet_revoke_sign` with scope `"fleet"`
and the grant id. Follow the status for the other computer: `removed`, `expired`,
`superseded` or a permanent refusal ends the copy. `unconfirmed` and
`unverifiable` do not mean the grant ended.

### Operations your guard calls

Send requests as `{"method": "…", "params": {...}}`. Connected Devices sends
successful replies and watch notices as bare JSON objects, without a `result`
wrapper.

- `callosum.fleet_keybook_read {}` returns an object with `devices` and
  `computers` arrays and the members `box_id`, `fleet_id` and `membership`, for example
  `{"devices": [], "computers": [], "box_id": "<32 lowercase hex>", "fleet_id": "<id>", "membership": "<32 lowercase hex>"}`.
  `box_id` is this computer's own machine id, which addresses it in a record's
  scope. `fleet_id` is the group that this computer is in, as the vault last
  answered. `null` means that no shared permission counts here: the vault said "in no
  group", or this computer was
  [removed from its account](#a-computer-that-was-removed-from-its-account). After a
  removal it is `null` whatever the vault says, and also before the vault has answered.
  Otherwise the member is missing until the vault has answered for the first time since
  Connected Devices started, so a missing `fleet_id` says nothing: keep the shared permissions that you have. A
  later answer that fails changes nothing. The member is also missing while Connected
  Devices cannot read the durable permission recovery state. A missing `box_id` means "not known yet",
  too. The rows and both ids are of the same moment, and a change of the group
  arrives as one object.
  The local [membership value](#noticing-a-removal-while-you-were-stopped) is
  absent while this computer stands outside, but is present before the vault
  has answered (once the durable state can be read) and when it answers "no group". It is never `null`.
  An authoritative book for a fleet with unresolved permission recovery also has
  `"hold": "<32 lowercase hex>"`. It is one opaque token for that fleet's active
  incidents, not an incident ID. The token changes when the nonempty set changes.
  The local `membership` is renewed on each active-set change in the current fleet,
  including the first book without `hold` after final release. A book never names
  another fleet's hold. Before the vault answers `fleet.list` after startup, its
  book omits `hold`; the vault answers that separate call without waiting for an
  authoritative book. While outside the account, `fleet_id` is `null` and neither
  `membership` nor `hold` is present, once durable state can be read.
  Every reader gets `hold`, including Approvals and Fonsos and Projects. A guard
  that supports `record-hold/v1` pauses shared allows on observation; verification
  keys remain available to check signed answers, and local permissions and denies
  still count. Connected Devices sends no `fleet.records_caught_up` for a held fleet,
  including to a guard that does not advertise `record-hold/v1`.
  [Hold key-book samples](../crates/fed-module/tests/fixtures/permission-recovery-hold-book-v1/cases.json)
  are generated from Connected Devices' handlers, not from a guard's implementation.
  The device rows are `{fingerprint, public_key_b64url, registered_at_ms, removed_after?}`.
  A record-only key of a paired computer's own Alfonso also has `box_id`, the
  32-lowercase-hex machine id of that computer, including when retained for
  removals. Guards get these rows. Approvals gets them only when its live manifest
  provides `own-app-keys/v1`; it must leave out all rows with `box_id` when
  judging an answer. If the same key counts through a paired app as well, it
  appears once, as the app's row without `box_id`, using the earlier eligible time.
  For readers that receive record-only keys, a live binding that started at or
  before a recorded removal keeps the key counting: its row has no `removed_after`.
  The cutoff stays if all live bindings started later, or if none is left.
  The book for an older reader is built without the record-only bindings.
  The computer rows are `{box_id, public_keys_b64url: [...], paired?}`. `paired: true`
  marks another computer that is paired here now, and that was neither removed
  from the account nor is missing from its list. The other rows are kept for the
  removals that those computers signed, so don't name them in a new permission.
  This computer's own row has no mark; add yourself with `box_id`. A paired computer
  that never announced a fleet-record key has no row.
  Readers ignore members that they don't know, in the object and in its rows.
  A retained removed device
  without an active registration has `registered_at_ms: 0` and `removed_after` set.
  A key ends when it's removed or replaced, and when its device is unpaired, paired
  again or removed from the account. While the account doesn't list a paired device,
  its key has `registered_at_ms: 0`, too. When the account lists it again under the
  same enrollment, the key counts from that moment.
  Give both timestamps to the crate: removed device keys still verify revokes, denies
  and the lifts signed before the removal, but do not authorize new grants or settings. Computer keys are the paired
  computers' announced fleet-record keys and this computer's own vault-backed
  announcement, when available. The process also keeps earlier versions it
  has seen for this computer and for each peer's unchanged pairing and machine
  id. While `hub.members` names the same current key for a computer as its own
  announcement does, this one included, the earlier keys in that row count too,
  so records signed before a rotation still verify after a restart. The rows also
  hold the last 16 fleet-record keys that each paired computer announced here,
  after it is unpaired, paired again or removed from the group too: its
  revokes and denies stay on the hub for good and must still verify. The crate accepts a
  computer's signature on a revoke or a deny only. Don't check results with these rows,
  because a result from a computer that has left doesn't count.
  `callosum.fleet_keybook_watch {}`
  sends the same bare object initially and again whenever the book changes.
  The vault keeps its own key book. Approvals (`reserved:cingulate`) may read and
  watch this one without being a guard, to check a signed answer on a card.
- `callosum.fleet_result_report {record_id, record_digest, seq, state, reason?, superseded_by?}`
  replies `{"queued": true}` after recording the answer and queuing it for publication.
  Only the issuer may report, for an exact id and digest delivered to it or
  held locally (a record returned by its `fleet.records_held`, or a local revoke
  or deny already queued). Increase `seq` per record within your guard spawn.
  The first report from a new spawn starts a new counter; within that spawn,
  reports at or below the last accepted `seq` are acknowledged without replacing
  the answer. Connected Devices owns the signed result's `revision`, which is
  not part of the guard protocol: it advances only when the answer changes and
  resumes above the revision stored in the bucket. Repeating an answer, as after
  a restart, publishes nothing and keeps the time it was first given.
  Use the crate's result states and field rules. `waiting` requires
  `signer_unknown`, `guard_unavailable`, for a lift only `deny_unknown`, or for a grant
  only `needs_check`; `refused` can carry a reason;
  `superseded` can carry `generation_conflict` and/or the winning setting id.
  Other states omit both optional fields. `queued` does not mean published.
- `callosum.fleet_revoke_sign {record}` takes only the canonical revoke record
  object, not a container or a signer field. Connected Devices supplies the
  signer `{key: "computer", box_id: <this machine id>}` when signing. The record
  must decode as `fleet-revoke/v1`, name the caller as `issuer`, name the current
  fleet, and scope `computers` to `"fleet"` or exactly this machine in a list.
  `issued_at_ms` can be up to five minutes ahead; there is no lower bound.
  `{"queued": true, "record_id": "<record id>"}` means the record is durable,
  not signed or published.
  Persist the person's confirmed intent with the local removal and retry the
  exact same record after a lost reply. If the vault refuses to sign it with
  `revoke_not_requested` and the hub doesn't have it either, Connected Devices stops
  trying: `callosum.fleet_record_status` then says `refused`, and no other computer
  gets the removal. That can happen after the vault was put back from an older backup.
  The same request again starts over. If fleet identity is unavailable, the
  call refuses with retryable `fed_not_ready`. "The current fleet" is the group that
  the vault names, also on a computer that was removed from its account. There the
  key book says `null`, and the record waits in the queue until the computer is back.
- `callosum.fleet_deny_sign {record, payload_b64url}` is the same for a deny. `record` is
  the canonical `fleet-deny/v1` object, with the rules above for its issuer, fleet,
  scope and time. `payload_b64url` is the payload as unpadded base64url: canonical JSON
  (RFC 8785) of at most 64 KiB, whose SHA-256 is the record's `payload_digest`.
  `{"queued": true, "record_id": "<record id>"}` means that both are durable. Connected
  Devices has the vault sign the record, tries again until that works, and publishes it.
  The same call after a lost reply changes nothing. Write the deny in your own store
  first, so that it counts here in the meantime. A lift can't be signed here: a device
  signs it, and Approvals puts it on the hub, as it does with a grant.
  A record that can't be taken is refused with `fed_bad_request`. The message is
  `kind_unexpected`, `issuer_mismatch`, `fleet_mismatch`, `not_addressed`,
  `issued_in_future`, `payload_not_canonical`, `payload_digest_mismatch`,
  `payload_too_large`, `record_id_in_use` (another record has this id) or a sentence.
  If the vault has said that it will never sign this record, each later call with it
  gets `fed_bad_request` with the vault's code in `detail.reason`:
  `deny_not_requested` or `deny_not_addressed`. The deny then counts only where your
  guard keeps it. After any other refusal by the vault Connected Devices tries again,
  so the record stays queued. A vault that doesn't know denies yet, for example, signs
  them after its update.
- `callosum.fleet_resync {request?,hold?}` replies `{}`. Without `hold` it requests full redelivery, including
  grants already answered. Use it after a store restore or loss. Connected
  Devices accepts `seq` from the start again and takes a fresh snapshot of the
  record bucket for the `fleet.records_caught_up` checks above.

  `request` is a name that you choose, 1 to 64 characters of `A-Z a-z 0-9 - _ .`. The
  `fleet.records_caught_up` that answers carries the same `request`, so you can tell it
  from one that was on its way before you asked. Send it only if Connected Devices has
  `fleet-resync-request/v1` in its manifest's `capabilities.provides`; an older one
  refuses it with `fed_bad_request`. The name is kept in memory only. After a restart of
  Connected Devices "caught up" comes without it, and you ask again.

  The request normally waits for a complete read of the records on your main
  computer, not for every computer to come online. Signing in to an account
  isn't required.

  Each call begins the delivery anew, also while one is under way. So if you ask again
  because no answer came, count the wait from the last delivery that you got and not
  from your question. Otherwise a long delivery never reaches its end.

  A guard that provides `record-hold/v1` pauses shared allows when its key book
  shows a hold, keeps enforcing removals and local permissions, and requests
  `fleet_resync` with the exact `hold` (32 lowercase hex digits) and a fresh,
  named `request`. The first vault book can omit `fleet_id` and `hold`: answer
  `fleet.list` without waiting for a hold or its acknowledgment. A unary book
  read or a request without `hold` does not count as an acknowledgment.

  Callosum requests `caller-attestation/v1` from the daemon. Both the watch and
  the acknowledgment must have a daemon-attested own caller matching the
  guard's live module, incarnation and spawn. They can use separate routes.
  A missing or mismatched attestation, a non-own caller, or a guard without the
  capability gets `fed_not_authorized` when attempting to acknowledge.
  An invalid `hold` or one sent without a valid `request` gets `fed_bad_request`.

  Callosum counts only a book sent by its watch while the fleet, hold token and
  `membership` are current, checked before and after the send. If the matching
  send is under way, the acknowledgment can wait up to five seconds for it to
  finish and be checked. If the book wasn't sent, was overtaken, the token is
  stale, there is no authoritative hold, or the wait expires, the reply is
  retryable `fed_not_ready` and the acknowledgment changes nothing.

  Success is `{}` with no new echo. If there is an active fleet lease, a new
  acknowledgment clears the guard's answers and starts a fresh delivery pass. Without
  a lease it only records the acknowledgment. Reopen the watch and resend the
  acknowledgment on every opening; the same token and registration count
  once, with no second reset. After a carrier restart, a lost or replaced
  guard registration, or a new hold token, acknowledge again. Ask a fresh
  correlated question on each book change, including membership or fleet
  changes; use a caught-up notice only if it answers the current question.

  [Generated acknowledgment requests and replies](../crates/fed-module/tests/fixtures/permission-recovery-hold-ack-v1/)
  are available for independent replay.

### Permission recovery reader rollout

Ship the reader first, across all participating modules. The Connected Devices reader
does not advertise local `permission-recovery/v1` or peer `permission-recovery-v1`.
It loads saved holds by fleet, sends them in the authoritative key book, accepts the
matching guard acknowledgment, and serves local status, but it does not release a
hold. It remembers skipped removals even without an incident. Changing or leaving a
fleet does not discard its recovery state, retained removals or queued requests to
publish a witness's signed completion notice.

The hold schema migration is not harmless. Undo across it restores the pre-update
store, which cannot preserve a hold. An older version cannot open the new store.
The supported undo target for an activating version is the reader, or an activating
version running in reader mode. The activating version adds no further migration of
this kind.

The store records the version that installed the hold schema and whether the store
already existed. If an activating version installs that schema on an existing store,
it stays in reader mode. A later update can activate because the prior version can
already read the schema; undo to that prior version returns to reader mode. An
activating version that creates a fresh store can participate at once. If Connected
Devices cannot read the schema's origin, it stays in reader mode. A witness in
reader mode cannot publish the signed receipt for its frozen permission inventory.
While that witness is online, other computers cannot use the override just because
its receipt is missing.

Before public activation, confirm that every installation has a compatible undo
target and can participate. Verify the configured guard set and installed versions
in the fleet census, exercise rollback and old-guard behavior, and complete the
joint trial with compatible guards, including deliveries of removals for other
computers.

#### Recovery requests in the reader

| Local operation | Params |
| --- | --- |
| `callosum.permission_recovery_hold` | `incident_id`, `fleet_id`, `hub_id`, `origin` |
| `callosum.permission_recovery_start` | the hold fields plus `recovery_id` and `witnesses` (sorted unique machine IDs) |
| `callosum.permission_recovery_preview` | `incident_id` |
| `callosum.permission_recovery_override` | `incident_id`, `preview_digest` |

The incident, fleet and machine IDs (including `origin`) are 32 lowercase hex
digits; hub and recovery IDs and the preview digest are 64. Hold and start require a
daemon-attested local `reserved:entorhinal` caller; preview and override require a
Direct caller. None is federated. The reader checks the caller first
(`fed_not_authorized`), then the request shape (`fed_bad_request`). An authorized,
well-formed request returns `recovery_not_ready` and changes nothing, even when it
retries a hold that is already stored.
[Generated reader requests and replies](../crates/fed-module/tests/fixtures/permission-recovery-reader-v1/)
are available for independent replay; they are not evidence of interoperation.

### Read a local permission recovery incident

`callosum.permission_recovery_status {incident_id}` is a local query for a
Direct caller or `reserved:entorhinal`. It is available in reader mode and
never federated. It reads stored state and locally observed facts; it does
not refresh membership, call a guard, or change any recovery state. An
unknown incident returns `recovery_unknown`, a malformed request (including
an ID other than 32 lowercase hex digits) returns `fed_bad_request`, and
other callers get `fed_not_authorized`. Unavailable local state returns
the retryable `fed_not_ready` rather than an empty answer.

| Reply member | Meaning |
| --- | --- |
| `held` | The current guard check proves the hold was acknowledged. `false` can also mean the incident is terminal or out of scope. Merely saving a hold does not prove acknowledgment. |
| `blocked_modules` | Sorted module IDs from the guard check: missing acknowledgment, incomplete inventory, unlisted record kind, or a guard with `to_sign` above zero but no known local record. No record ID is invented. |
| `missing_witnesses` | Sorted witnesses without a counted receipt, when the current local check knows the status of every witness. A verified receipt alone does not count if its pages do not check out. |
| `phase` | `holding` until the start is saved; otherwise `refilling`, `checking`, or `waiting`. `waiting` includes a missing connection to the bound hub or unresolved hub scope. Terminal phases are `complete` and `overridden`. |
| `blockers`, `more_blockers` | The first 64 unique known blockers, sorted by reason then ASCII identifier tuple, with absent identifiers before present ones. `more_blockers` is true exactly when more known blockers were left out. An empty or truncated list is not proof of readiness. |
| `done` | `none` before completion, after override or on a non-witness; `pending` for a stored done intent waiting for publication; `acknowledged` after publication is acknowledged. |

`held`, `blocked_modules`, `missing_witnesses`, and `done` are omitted when
the local state does not establish a value. In particular, after a restart
the guard and witness checks must run again; an omitted member is not
`false`, an empty list, or `done:"none"`. A hold still appears as `holding`
when its start is missing, even if the hub is disconnected or has changed.

Every blocker has `reason` and `incident_id`, plus the following members:

| Reason | Additional members, in sort order |
| --- | --- |
| `recovery_capacity` | none |
| `recovery_evidence_conflict` | `bucket_key` |
| `recovery_evidence_missing` | `bucket_key` |
| `recovery_hub_changed` | none |
| `recovery_removal_unresolved` | `module_id`, `record_id` |
| `recovery_signer_unknown` | `machine_id` for a computer, followed by `key_fingerprint` when known; only `key_fingerprint` for a device |
| `recovery_start_missing` | `origin` |
| `removed_without_receipt` | `machine_id` |

Keys are validated permission slots (`grant.<id>`, `revoke.<id>`,
`deny.<id>`, or `lift.<id>`), `recovery.page.<recovery_id>.<signer>.<index>`
for the first missing page of a verified receipt, or, on a non-witness,
`recovery.receipt.<recovery_id>.<signer>` for a witness known to be without
a verified receipt. Unreadable or refused contents at a relevant key count
as missing evidence. IDs of incidents, machines, and records are 32 lowercase
hex digits; recovery IDs and key fingerprints are 64. No container or
unverified key name appears in the reply. In `complete`, only a pending
done blocked by capacity can contribute `recovery_capacity`. A pending
done blocked by `vault_unavailable` contributes no blocker.

[Generated requests and expected replies](../crates/fed-module/tests/fixtures/permission-recovery-status-v1/)
are available for independent replay, not producer interoperability evidence.

### A computer that was removed from its account

Permissions that count on all of a person's computers don't count here after the
account service says this computer was removed, or after it signs in to an account
other than the one for which its work was confirmed. This computer then stands outside
the shared permissions. A refused token, no answer, a sign-out, or an unpairing alone
doesn't start this state.

Signing in to the account whose work was already confirmed ends this state without a
question. To use its work in another account, the person must instead confirm the move
with `callosum.shared_permissions_use`. A later removal or a different group named by
the vault cannot end this state. It survives a restart and isn't part of a trust backup.

If the store hasn't recorded a confirmed account, it checks the vault's next
`fleet.list` answer together with the sign-in, in either order. The current group's
`confirmed_account_id` names the previous account. If it differs from the sign-in,
the computer stands outside. If it matches or is absent, the sign-in confirms the
account without asking. A stored outside row already names the previous account.

While the computer stands outside:

- `fleet_id` in the key book is `null` and `membership` is absent. Everything
  else in the book stays as it is.
- `self` in the vault's `callosum.paired_devices_read` has
  `"removed_from_account": true` and neither `membership` nor `confirmed_account_id`.
- `callosum.fleet_revoke_sign` and `callosum.fleet_deny_sign` answer as before. The
  vault refuses to sign with
  `{"code": "computer_removed", "class": "permanent"}`. The record stays queued, and
  Connected Devices tries again every hour. When the computer is back, it tries the
  whole queue at once.
- Records are still delivered to your guard, but it isn't told
  `fleet.records_caught_up`.

Both watches send the change when it begins and when it ends. Samples of the key book
are in [`key-book-removed-v3`](../test-vectors/key-book-removed-v3/README.md).

**`null` on a first computer is something else.** There, `fleet_id` is `null` and
`membership` is present: the vault answered that it has no group yet. The group gets
its name with the vault's first key, so the vault must be able to make that key while
the book says this. Connected Devices never makes or chooses a group; it repeats
`current` of the vault's `fleet.list`. The order is recorded in
[`key-book-first-computer-v1`](../test-vectors/key-book-first-computer-v1/README.md).

#### Who removed this computer: `removed_from_account`

Only for `reserved:entorhinal`, the key book says that this computer was removed from its
account, and who did it:

```json
"removed_from_account": {"by": "other_device", "at_ms": 1798836408848}
```

- `by` is `this_computer` if somebody took this computer out of the account on this
  computer itself, and `other_device` otherwise. Connected Devices writes its own request
  down before it sends it, so a lost answer doesn't change the word. `by` is missing if
  the removal was written down by 0.1.21 or earlier: don't guess then.
- `at_ms` is when this computer learned of the removal, by its own clock. It stays the same
  over restarts. A later value is another removal, after this computer was in an account
  again in between.
- The member ends with the next sign-in to any account. It is missing for a computer that is
  outside for another reason, such as unconfirmed work.
- This computer learns of a removal at its first contact with the account service. Until
  then it can't know, and nothing says so.
- It doesn't say that the computer's Fonsos live elsewhere now, and it comes from the
  account service without a signature. Never delete anything because of it. If a new
  computer took this one's place, `callosum.replacement_read` says so.

Samples: [`key-book-own-removal-v1`](../test-vectors/key-book-own-removal-v1/README.md).

#### Noticing a removal while you were stopped

`membership` is a random local value of 32 lowercase hex characters. It changes
when this computer begins to stand outside or confirms a move to another account, and
is sent again only when this computer is no longer outside.
It doesn't change on a restart, a token renewal, a hub change, a sign-in, the end
of catching up or a new answer from the vault. If no value was saved, the first
read that needs one creates it. A trust backup doesn't carry it.

Guards read it in the key book; the vault reads it in `self` of the paired-device
reply. A missing value means "not known": this computer stands outside, or Connected
Devices is version 0.1.7 or earlier. Don't discard a value you have kept. The first
value you ever hear pauses nothing. If a value differs from the one you kept, pause
shared permissions and send your own named `callosum.fleet_resync`. Let the permissions
count again only after `fleet.records_caught_up` echoes that call's `request`.

A removal and return entirely before the update leave no trace in this value. If
this computer goes back to an earlier version, is removed and returns there, and
then updates again, it still has the old value.

### When "caught up" comes after a removal

`fleet.records_caught_up` means "you have everything that this computer's hub has". A
hub is the computer (or service) whose record bucket this computer reads. After a
return that isn't enough: while the computer was away, the person can have taken a
permission away on another computer. So pause all shared permissions when the computer
is back, and let them count again with the next `fleet.records_caught_up` for your
current fleet. Connected Devices then sends it by these rules:

- **While the computer is outside,** it is never sent, whatever you have answered.
- **After a return** Connected Devices reads the whole record bucket afresh and sends it
  again, also if you heard it before. As always, you must have answered that reading's
  revokes, denies, lifts and settings first. A revoke, deny or lift that this computer had kept
  from an earlier hub, and that it puts back on this one, counts like one of the reading itself:
  you must have answered it, too.
- **After a return by a sign-in,** the reading counts only if the hub certainly has what the
  other computers did meanwhile. The hub alone can't say so. This computer's own hub is as old
  as the removal, and the owner of another hub can have been away as well. So the computer asks
  the others ([below](#how-a-returned-computer-asks-the-others)), and until enough of them have
  answered you get records, but no "caught up" unless the person chooses to use the permissions
  anyway. If Connected Devices can't tell whose hub the connection goes to, it doesn't count
  as an answer from the others either.
- **If this is the only computer in the account,** its hub counts at once. Only the
  account's signed device list can say so, and only one that arrived after the sign-in and
  whose rows could all be read.
- **Once every ready guard was told,** the waiting is over, and any hub counts again as on
  any other computer.

The waiting survives a restart. A trust backup doesn't carry it. A new removal ends it, because
the computer is outside again, and a later return starts it anew. A sign-in to a different
account doesn't end it. A return because the vault names another group doesn't start it: this
computer never had that group's records, so there is nothing old to mistake for new. For the
same reason, the waiting ends when the vault names a group that this computer has never been
in, for example after a computer from another account was added. Connected Devices notes the
groups for this. A store that is older than these notes, or that took in a trust backup,
can't tell, and goes on waiting.

After ten minutes of waiting the module's health has the status `ok` with this summary:
"This computer was away from your account. Permissions for all your computers count here again
once it has heard from the others. Turn them on, or run ck callosum use-shared-permissions."

If a part has waited more than five minutes for an answer to a named request and
Connected Devices can't reach the records on another computer chosen as the main
one, health stays `ok` and names the parts that are waiting. The cause is
`permissions_wait_for_main`. Asking again doesn't restart the wait.

#### Use the permissions without waiting for the others

After ten minutes since the return and two uninterrupted minutes of waiting in this run,
Connected Devices can file a `consent.request` of kind `consent` with the local Approvals
module (`cingulate`). It requires `card-requester-callosum/v1` and `consent-no-expiry/v1`, and
at least one grant that might still stand here. It checks the grant records in the hub's current
reading, or, without the hub, grants from this fleet that it has already seen. A whole-grant
revoke known here ends a grant for this check; only its guard can judge expiry and other removals in its own
permission data. This check decides whether to ask, not which permissions count.

The [filing](../test-vectors/returned-computer-card-v2/README.md) has no expiry. If Approvals
has `card-words/v1`, `words` says each text of the card again as a phrase. If Approvals refuses
that with `elicitation_invalid_request`, the card is filed once more without `words`. Its two choices
are `use` and `wait`; `wait` is the default and needs no check. The return's nonce is the
`dedup_key` and `binding.request`, and `binding.computer` is this computer's machine id. Only
an `answered` record from Approvals with `answered_choice_id: "use"`, `presence: "verified"`,
and the matching computer and current nonce is a yes. A matching `answered` choice of `wait`
is recorded as a decline and is not asked again for that return. A refusal, silence, expiry or
withdrawal does not allow anything. Connected Devices reads the answer with `consent.get` by
key. If Approvals no longer has it, it can file again while still waiting, but not after a
written decline. It finds stale cards by key and withdraws them after the return ends, after
the person chooses yes, or when the computer becomes the only one in the account. Failed
withdrawals are retried across restarts. A yes is recorded once in device activity with the
answering device if Approvals names it.

With a hub, a yes lets the whole record bucket be read and answered without first hearing from
the other computers. The removals go first, then `fleet.records_caught_up`, and the return row
ends as usual. While the hub is off, each ready guard hears `fleet.records_caught_up` with
`through: 0` once for its start and each new question in this run of Connected Devices, echoing
`request` as usual. That message follows records already waiting in the lane. It does not attest
to a reading of the hub and does not end the return row. It ends after the next full reading of
the hub and the guards' answers. The computer keeps asking the others and takes in their
removals as before; a new removal ends the yes, too.

`callosum.shared_permissions_use {"use":true}` makes the same local decision for a
returned computer, including after a decline. It replies `{"changed":true}` for a
yes to using the permissions without waiting for the others.

If this computer is signed in to a different account than the one for which its work
was confirmed, the same operation instead asks whether to keep its work in the new
account. While signed out, pass `{"use":true,"account":"<id>"}` to ask before joining
that account. The yes before a join applies once, to that account only, and expires
after 24 hours by this computer's clock. An older version refuses the `account` member.

Once this computer is signed in, `account` may name that same account; the operation then
does the same as without it, except that it never asks for a computer that only returned
to its account. Any other account gets `{"changed":false}`. Connected Devices 0.1.14 to
0.1.21 answered that (and `{"will_ask":false}`) for every `account` while signed in, so a
program that asks after a join needs 0.1.22. The answer after a join is final: whether this
computer's work is confirmed is settled in the same transaction as the sign-in.

The yes takes effect in one transaction. If the sign-in changed while the question
was open, the operation refuses with `fed_operator_confirmation_stale` and asks the caller to try
again. The yes confirms the new account, ends the outside state, and starts catching
up with no computers carried over from the previous account. A device last named
by another account loses its access as if it were missing from its account's device
list; a device that no account named keeps its access.

The account answer is `{"changed":true,"pair_again":["<name>",…]}`. Names are sorted;
an unnamed device is `Unnamed device`. `pair_again` is `[]` if no device needs to be
paired again or the yes was given before joining. In the latter case the notice after
sign-in tells the person which devices to pair again. With nothing to confirm the
reply is `{"changed":false}`, without a question. A refusal or no answer changes nothing.

`{"check":true}`, with or without `account`, asks nothing and changes nothing. It
replies `{"will_ask":true}` if the same request with `"use":true` would ask now,
otherwise `{"will_ask":false}`. An older version refuses it with `fed_bad_request`.

The operation requires a direct caller and a passing "Verify it's you" check from the
CortexKit service whenever it asks a question. It is never federated. The command
is `ck callosum use-shared-permissions [--account <id>] [--check]`. With `--check` it
prints the reply to `check` as one line of JSON.

#### How a returned computer asks the others

A returned computer asks with a key in the `fleet-record-results` bucket of the hub that it
reads, whether that is its own hub or another computer's. The keys stand next to the results:

| Key | Written and deleted by | Meaning |
| --- | --- | --- |
| `catch-up.<box id of the returned computer>` | the returned computer | "I was away. Put on this hub what you have." |
| `catch-up-<box id of the returned computer>.<box id of the answering computer>` | the answering computer | "Everything that I have is on this hub." |

Both have the value `{"nonce":"<32 lowercase hex>"}`, in exactly this form. The nonce is new
for each return, so an answer to an earlier return doesn't count. A box id is a computer's
machine id, 32 lowercase hex characters. The hub lets a computer write only those keys of this
bucket that end in its own box id, so no computer can answer for another one.

**Answering.** A computer that sees such a request first puts on the hub what the hub lacks:
the revokes, denies and lifts that it has seen, then the records that its guards hold
(`fleet.records_held`), then its own revokes and denies that still wait for a signature. Then
it answers. If the hub didn't confirm one of these writes, if a guard didn't answer or wasn't
ready, or if the connection changed meanwhile, it doesn't answer and starts again after a
while. It answers a nonce once, and deletes its answer when the request is gone or has another
nonce. An answer that is left over because its computer was off does no harm. A computer that is
outside its account doesn't answer.

**Which answers are enough.** An answer says "my records are here", not "and nobody has more":
the computer that answers can have been away, too. It then has a request of its own on the same
hub, and writes that before its first answer. A computer that joined the account while the
returned one was out of it has no request, but it knows nothing of what happened before it came.
So the returned computer needs one of these two:

- an answer from a **witness**: a computer without a request that was in the account together with
  the returned one before the removal, and has been in it ever since. When the returned computer
  notes its removal, it also notes the computers in the device list that it had, each with its
  `enrollment_id`. A witness is one that the account's present list names with the same
  `enrollment_id`. A new name or new addresses don't change that. The time at which a computer
  joined isn't used, because the returned computer only knows when it noticed its removal, not when
  it was removed. After an update from a version that didn't note this, there is no witness.
- or an answer from every other computer in the account's device list. Nobody can know more than
  all of them do together.

One case stays open: a computer that was in the account all the time, but switched off, counts as a
witness, although it may have missed the same things. Nothing on the hub tells the two apart.

On its own hub it also needs an answer from every computer that is connected to it now and uses
that hub. A computer that is off isn't waited for: it brings its records when it comes back, as
to any other hub. When it has these answers, the returned computer reads the whole record bucket
again, and that reading leads to `fleet.records_caught_up`, if the same still holds at that
moment. Then, and also when a new removal ends the waiting, it deletes its own answers and after
them its request.

An example with three computers. A and B were removed and are back, and B uses A's hub. C wasn't
away, took a permission away meanwhile, and is off now. A and B answer each other, but both have
a request, so both go on waiting. If C comes, it puts its revoke on A's hub and answers, and A
and B are done once their guards have answered that revoke. If the person removes C from the
account instead, A and B are the only ones, both were away, and both are done.

A Connected Devices without this never answers, so a returned computer waits until one of the
others has the newest version.

**Keys that begin with `catch-up` aren't results.** Whoever reads this bucket passes over them,
whatever their form or value is, and never counts them as a broken result. The bucket
`fleet-records` has no such keys.

#### What a computer tells the others about its service

Each computer keeps one more key of its own in the bucket `fleet-record-results`, on the hub
that it reads:

| Key | Written by | Meaning |
| --- | --- | --- |
| `reads.<box id>` | the computer with this box id | "The CortexKit service here can read these forms of shared settings." |

The value is a JSON object in exactly this form, without spaces between its parts:
`{"reads":["fleet-setting-list/v1"]}`. The words are those that the service named in its last
`HELLO_ACK`, in `subc_capabilities`, and that begin with `fleet-setting`. Its other capabilities
aren't passed on. There are at most 16 words of at most 64 printable ASCII characters (space to
`~`), sorted by their bytes, each one once. `{"reads":[]}` means that the service named no such
word.

- **When it's written:** whenever the hub has something else at this key. So a computer writes
  after its start, after a new connection to its service, which can be another version by then,
  and after a change of the hub or of the group. While it is outside its account, it writes
  nothing.
- **How it's read:** a value of any other form, or of more than 2,048 bytes, counts as if the
  computer had said nothing. A word that the reader doesn't know is valid.
- **A computer that is off** counts with what it left on this hub. On a new hub it has said
  nothing until it is back.

Nobody deletes these keys. After a step back to a Connected Devices without them, the last value
stays, although the service may be older by then. A setting that such a service can't read is
then refused there, `callosum.fleet_record_status` shows that, and the person can sign that
setting alone.

**Keys that begin with `reads.` aren't results either,** and they have nothing to do with the
waiting after a return. Whoever reads this bucket passes over them.

#### Which device signers a computer knows

Each computer also keeps `signers.<box id>` in `fleet-record-results` on the hub it
reads. The box id is its own 32 lowercase hex digits. The value is compact JSON:
`{"signers":["<64 lowercase hex digits>"]}`. It lists the fingerprints in the
computer's current key book under `devices` and `tap_devices`, sorted by bytes,
each once. `{"signers":[]}` is a complete, empty list. If the book has more than
128 distinct fingerprints, the computer writes `{"signers":null}` instead: the
absence of a fingerprint then says nothing.

Like `reads.<box id>`, the line is written when the hub has a different value or
no value, including after a change of hub. A computer writes it at most once a
minute and not while it is outside its account. Nobody deletes it. A missing or
malformed line says nothing. Keys that begin with `signers.` are not results,
regardless of their value.

### Second keys in the key book

A device can have a second key, which signs without asking the person
([A second key that signs without asking](#a-second-key-that-signs-without-asking)).
A module that tells the two apart lists `fleet-guard-tap/v1` in the
`capabilities.provides` of its manifest. Its key book then has a third array,
`tap_devices`, with rows of the same form as `devices`. Approvals gets it by the
same rule, Fonsos and Projects never. Every other reader gets the book without this member and can't mistake
a tap for a check, but a record that a second key signed has an unknown signer
there.

- A key in `tap_devices` is never in `devices`. Decide yourself whether a tap is
  enough for a record on this computer.
- `registered_at_ms` is the later of two moments: when the second key was
  registered, and when its first key began to count.
- A key that ended has `registered_at_ms: 0` and `removed_after`, as in `devices`.
  While the first key doesn't count, the second one doesn't either.

Connected Devices delivers a grant that a second key signed like any other grant.
It doesn't judge whether a tap is enough: the guard does, and answers `waiting` with
`needs_check` if its computer wants the person's check. A guard that doesn't know
second keys answers `signer_unknown`. A record of any other kind, or a grant signed
in a list, never counts with a second key. Connected Devices holds it as
`signer_unknown`.

### Status for clients

`callosum.fleet_record_status {records: [{id, digest}]}` accepts up to 64 records
and returns a bare object with a `records` array (`{"records": []}` for an empty
request). An unseen record is `{id, digest, known: false}`. So is a
setting that a newer one has replaced, once 7 days have passed since it was
delivered on this computer and the answer about it is published. A setting never
delivered here becomes unknown as soon as it is replaced.
A known record also has `kind`, `targets_complete` and `targets`. For a fleet-wide
record without the authenticated member list, `targets_complete` is false;
the list contains this machine and computers with verified results, not every
paired computer. Each target has `machine_id`, `state` and, when applicable,
`reason`, `superseded_by`, `result_at_ms` and `revision`.

| State | Meaning |
| --- | --- |
| `queued` | The local revoke, deny or answer is durable but not yet published. |
| `pending` | There is no local guard answer yet. |
| `waiting` | A prerequisite is missing: `signer_unknown`, `guard_unavailable`, for a lift `deny_unknown` (the computer doesn't have the deny, so the lift has had no effect there), or for a grant `needs_check` (it was signed by a tap, and that computer wants the person's check). An otherwise unconfirmed computer also gets `signer_unknown` if its complete `signers.<box id>` list on this hub omits the record's device signer. A valid result takes precedence. |
| `unconfirmed` | The other computer's key is known, but there is no valid result for this record in its slot and no complete list showing that it doesn't know the record's device signer. |
| `unverifiable` | No authenticated fleet-record key is available: `reason: "not_paired"` for an unpaired computer, or `"key_unknown"` for a paired computer that has not announced a key. |
| `applied`, `applied_overridden`, `refused`, `expired`, `removed`, `superseded` | The guard's answer. A remote answer shows its signed time and revision, not an assertion that it is current. |
| `refused` with `reason` `revoke_not_requested`, without `result_at_ms` and `revision` | The vault doesn't know this removal any more and will never sign it, so no other computer gets it. Only this computer's row can say so. Tell the person to remove the permission again. |
| `refused` with `reason` `deny_not_requested` or `deny_not_addressed`, without `result_at_ms` and `revision` | The vault will never sign this deny, so no other computer gets it. Only this computer's row can say so, and only for a deny of its own that isn't signed. It replaces the guard's answer. |

`refused` can carry any `reason`, so show one that you don't know as a plain refusal.
Treat a `state` that you don't know as one without an answer.

`callosum.fleet_record_status_watch` takes the same parameters and sends the
same bare status object initially and on change, including when a computer's
signer list changes the reason it hasn't confirmed. Both status operations are local
and never federated. They admit:

- the direct caller and `reserved:cingulate` (Approvals), which see every record
  as described above, with unchanged replies;
- a nonce-verified `fleet-guard/v1` module, that is, a module whose route
  principal proves its launch nonce and whose live catalog registration declares
  the `fleet-guard/v1` role — the same modules that may call
  `callosum.fleet_result_report` and read `callosum.fleet_keybook_read`. A guard
  is admitted for records that **it issued** (`issuer` equal to its module id).

Connected Devices announces this support with `fleet-record-status-guards/v1` in
its own `capabilities.provides`. A reader that needs it, such as a vault that
wants a guard's status without asking another computer's vault, checks for it
there; without it the vault keeps asking the other vault. A guard does not
have to declare that capability itself.

**What a guard sees.** A guard gets the same reply shape and the same target rows
as above for records it issued, and may pass up to **64** records in one call, as
today (`id` 32 lowercase hex, `digest` 64 lowercase hex). For it, everything else
in a reply or watch notice is `{id, digest, known: false}`, byte for byte the
same row as a record nobody has seen:

- a record of another issuer, even when this computer holds the record or signed
  results about it, and
- a record whose issuer can't be determined from record bytes held here — for
  example when only a result is here and no container or record, because the
  issuer comes only from the record itself, never from a result's `guard` field
  or a store row alone.

The watch sends the guard-shaped object initially and again **only when that
object itself changes**. A change to another issuer's record — its state, reason,
count, revision or arrival — leaves that object unchanged, so it sends no notice
and changes nothing in a notice. No event, count, revision or timing of notices
tells the guard about another issuer's records. If the guard's spawn is replaced
or it stops being a live nonce-verified `fleet-guard/v1` module, its open watch
ends with `fed_not_authorized` and later reads are refused with the same code.

**How a reader reads another computer's answer.** A reader of these rows (such
as a vault whose guard reads them) uses them for showing: no permission begins
or ends on the reader's computer because of them, and the row's `state` and
`reason` come from the signed answer of the computer named by `machine_id` — its
hub can't invent one, because the computer signs it. For `removed`, `expired` or
`superseded` from another computer, that computer has ended the permission there;
`refused` also ends it there when its reason is for good (table below). For
`unconfirmed` or `unverifiable`, that computer hasn't said anything that counts
yet, so a reader shouldn't promise either outcome. A later answer from the same
computer has a higher `revision`, and a reader follows the newest answer: a row
that ended can come back if that computer changes its mind. It needs no switch,
and the other computer need not be online at that moment — if it was off when a
permission was taken away, it answers when it is back and the state changes then.
Connected Devices keeps the highest revision it has seen of each answer in
memory only, so a hub can hold an answer back or a restart of Connected Devices
can show an older one the hub still holds; then the row is out of date and
nothing else happens.

**Which refusals another computer can still change.** For a target row of
`state` `refused` (and for the `expired` state, which carries no `reason`), the
`reason` decides whether another computer can still change its answer:

| Category | Reasons | Can another computer still change it? | Why and what a reader does |
| --- | --- | --- | --- |
| For good | `expired` (also the `state` `expired`), `signature_invalid`, `window_too_long`, `record_invalid`, `record_not_canonical`, `payload_missing`, `payload_not_canonical`, `payload_digest_mismatch`, `signer_form_refused`, `fleet_scope_refused`, `signer_removed` | No — these follow from the record itself. | `signer_removed` is for good because a key registered again counts only from that moment, so an older record stays refused. |
| Not for good | `signer_unknown`, `issued_in_future`, `fleet_mismatch`, `not_addressed`, `kind_unexpected` | Yes — these follow from that computer's moment. | `kind_unexpected` can mean an older version that doesn't know this kind yet. A later answer with a higher `revision` replaces this one. |
| The guard's own reasons | `issuer_mismatch` and other reasons a guard itself names | They belong to the guard, which knows them. | Connected Devices doesn't rank them. A reader that doesn't know one treats it as not for good. |
| An unknown reason | Any `reason` a reader doesn't find above | Counts as **not for good**. | The row stays and says it wasn't confirmed by that computer (for example "Not confirmed by Birch"). |

| Error | When |
| --- | --- |
| `fed_not_authorized` | A caller that is not admitted; also a guard whose spawn was replaced or that stopped being a live guard while its watch was open. |
| `fed_bad_request` | `params` isn't `{records: [...]}`, `records` has more than 64 entries, or an `id` or `digest` isn't lowercase hex of 32 or 64 characters. |
| `fed_not_ready` | Connected Devices has no fleet carrier yet or the store can't be read now. |

Samples: [`fleet-status-for-guards-v1`](../test-vectors/fleet-status-for-guards-v1/README.md)
(guards) and [`fleet-record-status-v1.2`](../test-vectors/fleet-record-status-v1.2/README.md).

### Which computers can read a list of settings

A person can confirm several shared settings with one signature. An older CortexKit service
refuses such a list, and an app sees only the service of its own computer. So it asks Connected
Devices about the others with `callosum.fleet_computers_read`, if that has
`fleet-computers-read/v1` in its manifest's `capabilities.provides`. `params` must be exactly
`{}`. The operation is a query without a watch, is never federated, and admits only the direct
caller. The reply is a bare object:

```json
{"complete": true, "computers": [{"machine_id": "<32 hex>", "reads": ["fleet-setting-list/v1"]}]}
```

**The rule for a reader:** sign one list only if `complete` is `true` and every row has
`fleet-setting-list/v1` in `reads`; otherwise, and when the read fails, sign one by one.

| Member | Meaning |
| --- | --- |
| `computers` | This computer and every other one in the account's signed device list whose machine id is known here, sorted by `machine_id`. |
| `reads` | The forms of shared settings that the computer's service said it can read, sorted. Absent if it hasn't said anything here, for example because its Connected Devices is older or because it hasn't been on since the hub changed. `[]` if it said something, but named none. Ignore words that you don't know. |
| `complete` | Whether `computers` certainly has all of the person's computers. |

`complete` is `false` if this computer is signed out or
[outside its account](#a-computer-that-was-removed-from-its-account), if no device list has
arrived since the last sign-in, if a row of that list couldn't be read, if the list doesn't have
this computer, or if a computer in it isn't paired here, because only a pairing tells its machine
id. Signed out or outside its account, a computer lists only itself.

What another computer said comes from the hub
([the keys](#what-a-computer-tells-the-others-about-its-service)). While the hub can't be
reached, the rows of the others have no `reads`.

| Error | When |
| --- | --- |
| `fed_not_authorized` | Any caller other than the direct one. |
| `fed_bad_request` | `params` is missing or isn't `{}`. |
| `fed_not_ready` | Connected Devices is still starting, or its store can't be read now. |

Samples: [`fleet-computers-v1`](../test-vectors/fleet-computers-v1/README.md).

## Local producer operation: `callosum.push_submit`

The producer path is prefrontal → `callosum.push_submit` → hosted
`POST /v1/push/submit` → APNs or FCM. Prefrontal chooses the phone's sealing key
as in §2; callosum performs no sealing and holds no platform credential. It
reuses the profile rendezvous URL, device credential and 10-second HTTP client
used for the device read.

The local request is `{"method":"callosum.push_submit","params":{...}}`.
The six common params are `target_x25519_pubkey_hex` (64 lowercase hex),
`environment` (the route's issuer name, 1–32 of `a-z 0-9 _ -`; today `sandbox`
or `production`), `sealed_payload_base64` (nonempty standard base64,
optional padding; decoded, version 2 or 3, at least 10 and at most 2,105 bytes:
the version byte, an 8-byte sender key id, then the encapsulated key and
ciphertext; see §4.1), `kind` (`delivery`, `thread_update`, `room_mention`,
`notice`, `notice_summary`, `confirmation_waiting`, `retraction`, `resolved`),
`collapse_id` (1–64 printable ASCII
bytes), and `interruption_level` (`active` or `time-sensitive`). Silent kinds
`retraction` and `resolved` cannot use `time-sensitive`.

`confirmation_waiting` also requires `expires_at_ms`, a string of decimal
digits representing Unix milliseconds. At admission, Callosum refuses an
expiry at or before its current time or more than 300,000 milliseconds ahead.
Every other kind refuses `expires_at_ms` as an unknown param, even when it is
`null`. Invalid params return `fed_bad_request`, naming the field, before any
HTTP request. Sealed-payload
refusals read `params.sealed_payload_base64 has unknown version`, with
`detail: {"reason":"unknown_version"}`, for any first
byte other than 2 or 3 (including retired version 1),
`params.sealed_payload_base64 is too short for version N` for undersized frames,
or `params.sealed_payload_base64 exceeds N decoded bytes`, where N is the cap of
the frame's version. Callosum checks only the frame's version byte and decoded
length; it never opens the frame, and forwards `sealed_payload_base64` unchanged.
Go by `detail.reason`, not by the sentence. A newer Callosum may take a version
that this one refuses, so a sender can keep the alert and submit it again later.
Every other `fed_bad_request` is final: the same request gets it again. Earlier
Callosum versions send the sentence without `detail`.
Version 1 is refused with the same code and message as every unknown version,
regardless of its length. The HTTP JSON contains the six common fields, with
the target renamed `x25519_pubkey_hex`, and the unchanged `expires_at_ms`
string for `confirmation_waiting` only. There are no `title` or `body` fields.
See §4.3a for the fixed alert and its silent withdrawal. Producers must wait
until the hosted service and the receiving phone support the new kind before
sending it.

This local management operation is a mutation, not a query. Callosum keeps the
daemon-stamped `RouteBindRequest.principal` that the SDK delivers, indexed by
channel and epoch, and uses `RequestCtx.route_handle()` to find it. Only
`reserved:prefrontal` may submit; every other or missing principal receives
`fed_not_authorized`, naming the caller, before any HTTP request. Route teardown
removes the retained principal. The operation is never federated, even if an
expose list includes it.

HTTP 200 response bytes are read through an explicit 64 KiB cap and returned
unchanged up to and including that limit, preserving key order and spacing.
The cap applies to streamed bodies even without `Content-Length`. The other
outcomes map as follows:

| outcome | reply |
| --- | --- |
| HTTP 200 body over 64 KiB | `{"ok":false,"error":"rendezvous_indeterminate","retryable":true}`, because the push may already have gone out |
| known connection-establishment or request-construction failure | `{"ok":false,"error":"rendezvous_unavailable","retryable":true}` |
| ambiguous send failure, timeout or reset after sending, or response-read failure | `{"ok":false,"error":"rendezvous_indeterminate","retryable":true}`; delivery may have occurred |
| HTTP 400 or 401 | `{"ok":false,"error":"rendezvous_refused","retryable":false,"observed_status":N}`; the hosted service refuses these before any platform call |
| any 5xx | `{"ok":false,"error":"rendezvous_indeterminate","retryable":true,"observed_status":N}`; a Cloudflare 502 or 504, or an exception in the hosted service, can follow the APNs call, so the status does not prove non-delivery |
| any other non-200, including 429 and other 4xx | the same indeterminate, retryable reply with `observed_status`; the hosted service defines no such reply, so no delivery outcome can be inferred |

Non-200 response bodies are ignored. A missing rendezvous configuration or
credential returns `fed_target_unavailable`, as for push-device reads. Each
validated submission logs its kind, the outcome code and the first eight hex
characters of the target fingerprint, never the payload or a token.

On HTTP 401, callosum checks the current device credential. It retries the
submission once only if the bearer changed; the 401 proves nothing reached the
platform. The outcome table applies to the final attempt. No other outcome
triggers a second submit. The hosted service checks the expiry if an alert
passes its deadline in flight.

Local-operation vectors live in `test-vectors/push-submit/`.
`worker-replies.json` vendors the exact route replies produced by the hosted
service; the generated `responses.json` holds only callosum-produced outcomes,
and `sealed-versions.json` holds the refusals of retired version 1 and the
version 2 size boundaries. The contract is published under the
`push-submit-vectors-v3.x` tags: v3.0 retires version 1, v3.1 adds the
`room_mention` kind, and v3.2 adds the `notice` and `notice_summary` kinds.
`worker-replies.json` keeps its earlier bytes until it is regenerated from the
live hosted route. The `push-submit-vectors-v3.3` additions are in
`test-vectors/push-submit-v3.3/`: a `confirmation_waiting` submit, expiry
refusals, and a silent withdrawal after the alert deadline.
`test-vectors/push-submit-v3.5/` adds the version 3 size boundaries, the
unchanged forwarded request and an unknown-version refusal. The earlier
vectors, including the former refusal of version 3, are unchanged.

## Retired waiting calls

Waiting calls (calls queued for an offline provider, with their result notices)
were removed in the change listed as "Waiting calls retired" in the revision
history: callosum no longer accepts or queues them or sends their notices, a
store upgrade (schema 78) deletes the queue with its receipts and outbox, a call to an away
provider is refused with `fed_peer_away` rather than queued, and callosum does
not negotiate `deferred-v1` even when an older peer offers it.

## Causes

Connected Devices can include structured facts about its own refusals, so an app
can explain what happened in the person's language. The outer error code, English
`message`, and any `detail.reason` still mean what they did before.

- For a local program's `fed:` call and for local management errors, the list is
  `detail.causes` when Connected Devices can explain the refusal. Errors relayed
  from other modules keep their own detail unchanged.
- In `pairing_computer_watch`, `pairing_qr_watch`, and `remote_pairing_watch`, the
  list is `causes` alongside the state. A QR confirmation reply that reports a
  mismatch also puts `causes` alongside its result.
- A finding of `ck-callosum doctor` has its cause beside its `summary`, for a caller
  that names `causes/v1` in `CORTEXKIT_DOCTOR_READS`. The database being too new and
  a store that wasn't checked are causes of the shared libraries, with their owner in
  `module`.
- The answer to a health check has `causes` beside its `summary`. They follow the
  order of the summary, including settings refusals or approvals still needed.
  The list keeps up to eight causes, also those that the summary has no room for.
  The CortexKit service passes on the first 4 KiB of it. While Connected Devices
  starts and says so in its summary, there are no causes. An entry can also be
  there with the status `ok`; then it is news and no fault.

These lists follow the [causes contract](https://github.com/cortexkit/commons/blob/HEAD/crates/cortexkit-causes/CONTRACT.md).
Readers skip unknown members; they must not require `causes`. The catalog is
available as `ck-callosum --causes` and as the release file `causes-callosum.json`. Beside
`causes` it has `phrases`, the texts that report no fault. So far those are the texts of the
[card of a returned computer](#use-the-permissions-without-waiting-for-the-others).
In a pairing operation or watch, `target.id` is the other computer's fingerprint:
its machine ID is still a claim and might belong to another computer. For an
already paired computer, use its bound machine ID when known and its fingerprint
otherwise. `target.name` is the saved name when known.
Where a sentence says "this device", it means the one that shows it. A phone can also
get such a cause from a computer that asked another one. Then `device` is the one that
asked, with its fingerprint as the `id`: "studio isn't allowed to do that on laptop".
On a call, `started: "no"` means it definitely did not run. `started: "unknown"`
means a change or an operation with a cost lost its answer or broke off: check
what happened before trying again. `started: "yes"` can say a change ran but its
answer was left out. An uncertain read and a pairing or health state leave
`started` out. If a target part reports it is restoring, warming up, or
reloading, the cause says so rather than just saying it isn't answering.
Federation between devices adds no causes to its own errors; a client library
can explain those errors using the existing wire codes and refusal hints. Apps
give the library a `CauseTarget` with a machine ID or a fingerprint and an
optional display name; it does not need the paired computer's connection data.

## Appendix: Revision history

Revisions r1 to r16 cover the hosted push surface (§1 to §8) and the local
operations added alongside it. Where applicable, later changes are listed by
the test-vector set that publishes them.

| Revision | Change |
| --- | --- |
| `device-removal-other/v1` | Adds four local, stamped [desktop device-removal operations](desktop-device-removal.md). The existing pending-card operations are unchanged. |
| r1 | First specification of the push surface: routes (§3), submit (§4), gating (§5), content rules (§6) and the threat model (§7); a later r1 edit replaced an estimated sealed-blob cap of 2112 bytes (64 bytes of overhead, 15 bytes too permissive) with the measured 2097 (§4.1). |
| r2 | Added the version-byte exception and the refusal of unknown versions (§2), the distinct submit refusals (§4.1a) and the three preconditions for the fingerprint refusal (§3.1a). |
| r3 | Added the operational outcomes to the refusal table, removed the `route_dead` refusal, made `key_mismatch` read a durable flag and made a mismatch disable delivery in the refusing commit (§3.1a, §4.1a), and added the fourth gating condition (§5). |
| r4 | Split platform rejections into three classes and added the 410 timestamp rule (§4.1a). |
| r5 | Specified the route table schema (§3.1c, then numbered §3.1b). |
| r6 | Defined idempotent registration as leaving the timestamp unchanged and required a strict advance on change (§3.1), and recorded that the fence needs an exit (§3.1c). |
| r7 | Specified the fence-clearing rules (§3.1c). |
| r8 | Required route deletion inside the revocation transaction (§3.2) and the clearing of the recorded fingerprint with the fence (§3.1a), added the catch-all refusal row and `upstream_indeterminate`, and added route identity to the 410 rule (§4.1a). |
| r9 | Recorded route deletion in the revocation transaction and the nullable fingerprint cleared by re-enrollment as implemented (§3.1a, §3.1c, §3.2). |
| r10 | Stated the condition that a token's account id is not chosen by its holder (§5.1), and named attribution and rate limiting as needed for the device-to-human risk. |
| r11 | Extended the size check to the whole emitted APNs payload (§4.1). |
| r12 | Rolled back a partial rate-limit debit and kept storage faults out of `rate_limited` (§4.1a). |
| r13 | Added the `bad_environment` refusal at registration (§4.1a). |
| r14 | Prefixed the alert title with the submitting device's enrolled name (§5.1); r16 later replaced this. |
| r15 | Described how a sender obtains the sealing key, first by operator configuration (§2); added the same-account lookup (§3.1b, moving the route table to §3.1c), the fenced and unproven route states, the implementation traps (§7.0) and the analysis of the unauthenticated seal (§7.1); and added the local management operations, including `callosum.push_submit`. |
| r16 | Replaced the submit request with kinds, fixed alert text, silent pushes, a collapse id, an interruption level and separate 120-per-hour alert and silent budgets (§4.3a, §4.4); later r16 edits made the alert title the fixed `Alfonso` instead of the enrolled device name, which had been chosen because it survives when the payload cannot be decrypted (§5.1), added payload version `0x02` and retired `0x01` (§4.1), and added the `room_mention`, `notice` and `notice_summary` kinds (§4.3a). |
| `computer-pairing-ops-v1.1` | Added `callosum.devices_watch` and the `self.fingerprint` and `self.account_name` members of `callosum.devices_read`, and made `callosum.unpair` return `fed_not_paired` instead of `fed_bad_request` for a well-formed fingerprint that names no paired device. |
| `push-submit-vectors-v3.0` | Made `callosum.push_submit` refuse payload version `0x01` as an unknown version before network I/O, because the iOS client no longer opens it, and moved the accepted and validation samples to version `0x02`. |
| Waiting calls retired | Removed waiting calls, their result notices and the `deferred-v1` feature, and removed callosum's tool-provider operations (`role.describe`, `tool.catalog`) and the `federation_call_*` tools. |
| `push-submit-vectors-v3.3` | Added the fixed `confirmation_waiting` alert with a required expiry; its silent withdrawal can be sent after the deadline. |
| Reviewed phone operations | Added a built-in declaration for `mcp-stdio-adapter`'s `connectors.list` query and `connectors.watch` watch, available to release-proven phones under the usual per-device switches and declaration checks. |
| Late confirmation alert | A phone whose connection is lost before it answers a shared confirmation or review gets its one `push.confirmation_waiting` alert when the loss is noticed. Before, a notice handed to a dead connection counted as delivered and the phone got no alert. No new wire vocabulary. |
| Shared reviews nobody can show | An any-device review that finds a connected device, but none that can show it, is now answered `review_unsupported` instead of `not_connected`, as for a review sent to one device. |
| `computers-read-v1.3`, `computer-pairing-ops-v8` | Added Engram-only pairing and account facts to `callosum.computers_read` and the computer-only automatic `engram/backup-join` share. Existing computer lookup callers keep the same replies. |
| `devices-local-network-v1` | Added the optional `self.local_network` member of `callosum.devices_read` and `callosum.devices_watch`, which says that macOS refuses `ck-callosum` the local network. |
| `push-fcm-v1`, `push-submit-vectors-v3.4` | Added Android phones over Firebase Cloud Messaging: the issuer `fcm`, `DELETE /v1/push/route`, the data message and Google's answers (§3.1, §3.2, §4.1a, §4.3b). Readers of routes accept any well-formed issuer name. |
| `push-fcm-v1.1` | Corrected the app's samples: a confirmation ends with `retraction`, not with `resolved`, and a settled question ends with `resolved` outside and `ask_resolved` inside the seal. Neither the service nor a sender changes. |
| `android-proof-v1` | Added `callosum.own_proof_read` for phones, and the member `proof` for phones with an Android proof in the rows of `callosum.devices_read` and `callosum.devices_watch` and in the reply of `callosum.pairing_qr_confirm`. Rows and replies for every other device keep their bytes. |
| `hub-set-v2`, `computer-pairing-ops-v9`, `device-approval-ops-v1.6`, `local-approval-key-v1.3`, `desktop-approver-v1.1` | A missing confirmation says why in `detail.reason` (Why a confirmation is missing), with a sentence for the person as its message; the codes are unchanged. **`callosum.remote_pairing_batch_open` has two new refusals:** `fed_operator_confirmation_refused` and `fed_operator_confirmation_backoff`. Before, it answered every failed confirmation with a batch that ended as declined; now only the person's own decline does. |
| `android-proof-v1.1` | Added `session_proven` to the reply of `callosum.own_proof_read`: whether the session that asks is proven. The other samples of `android-proof-v1` are unchanged. |
| `android-proof-v1.2` | Added `vault_held` to the reply of `callosum.own_proof_read`, only while this computer keeps the phone away from its vault. Every other answer keeps its bytes. |
| `android-approval-key-v1` | Added `chain` to `callosum.consent_key_register` for phones with an Android proof, with the refusals `attestation_refused` and `attestation_unavailable`. Such a phone loses its approval key with its accepted proof. Nothing changes for iPhones and desktop apps. |
| Full account | Named what `cloud_code` `activation_pending` means when a join is approved. No message changes. |
| `computer-pairing-ops-v10` | Added the optional `app` of `callosum.pairing_computer_confirm`, and the optional `window_id` of `callosum.remote_pairing_batch_open` and `callosum.approval_key_confirm`, so that Alfonso needs one question instead of three for a new computer. Without these members nothing changes. |
| `pairing-qr-watch-v2` | A QR pairing can come over the account's relay: `source_addr` in `callosum.pairing_qr_watch` is then the word `relay`, and `callosum.pairing_qr_open` shows a code without an address if this computer is connected to the account service. |
| `pairing-qr-watch-v3` | `callosum.pairing_qr_watch` has the optional member `already_paired` in `claimed`: the device is paired here, and a yes replaces that pairing. Before, the confirmation of such a device ended as `mismatch`. The reply of `callosum.pairing_qr_confirm` has the optional member `reason` for right words that granted nothing. Readers ignore members that they don't know. |
| Route names, budgets | `platform_token` in the answers of `GET /v1/push/device/{target}`, `callosum.push_device_read` and `callosum.push_targets_read` is a name for the route now, no longer the phone's address (§3.1b). A phone takes up to 480 alerts and 480 silent messages per hour from all senders together (§4.3a). No message changes its shape. |
| Reasons for a missing confirmation | `detail.reason` can be `account_without_password` as well ([Why a confirmation is missing](#why-a-confirmation-is-missing)). Such a refusal had `unavailable` before. |
| Signatures over several records | A guard needs `cortexkit-fleet-records` 0.2.2 to read a grant that a device signed together with others. Connected Devices passes it on unchanged. |
| `computer-pairing-ops-v11` | `callosum.pairing_computer_watch` has a new `reason` for `failed`, `machine_already_paired`, with the member `old_device`. Before, this ended as `interrupted`. An app that doesn't know the reason shows it as any other failure. |
| `computer-pairing-ops-v12` | Added the optional `online` and `last_seen_ms` to the rows of `callosum.pairing_candidates_read` and `callosum.pairing_candidates_watch`: whether a computer of the account is connected to the account service now, and when it last was. Absent means "not known". Readers ignore members that they don't know, so nothing else changes. |
| `computer-pairing-ops-v14` | `callosum.pairing_computer_confirm` takes `app` together with `allow_introductions: true`, and one question names both. The new member `app_may_allow_introductions: true` in the reply of `callosum.pairing_computer_open` says so before the request; without it the two are refused together, as before. |
| `computer-pairing-ops-v13` | A computer isn't paired with its own copy any more: `callosum.pairing_computer_watch` ends as `failed` with `machine_already_paired` and the new member `this_computer: true`. Before, the two were paired and one was missing from the list of computers. Readers ignore members that they don't know. |
| `computer-pairing-ops-v16` | `callosum.pairing_computer_watch` can include `peer_still_paired: true` while the window waits. Readers that do not know the member ignore it as before. |
| `start-anew-v1` | `callosum.start_anew` is new. |
| `start-anew-v2` | `callosum.start_anew` asks on the caller's route when the vault has no identity item. |
| `device-approval-ops-v1.8` | One request that callosum can't read no longer makes the whole list fail. `callosum.device_approvals_read` and `callosum.device_approvals_watch` have the optional member `unreadable`, the number of such requests, and an answer to one is refused with the new `detail.reason` `unreadable`. Readers ignore members that they don't know, so they show the requests that can be read. |
| `presence-marks-v1` | Added the optional member `marks` of `callosum.presence_watch`, announced by the hello feature `presence-marks-v1`: `{"replayed":true}` after the last replayed request, and `remaining_ms` in every request notice. A watch without the member keeps its bytes. |
| `presence-words-v1` | Adds the optional member `words` of `callosum.presence_watch` for display phrases alongside `summary`. Announced from 0.1.8 on. |
| `presence-result-v1` | Added the optional member `results` of `callosum.presence_watch`, announced by the hello feature `presence-result-v1`: one more notice that says whether the service counted the device's signed answer ([Whether an answer counted](#whether-an-answer-counted)). A watch without the member keeps its bytes. |
| `hub-conflicts-vectors-v1.2` | Added the optional `account_joined_ms` to rows with `device_class: "computer"` and to `self` in `callosum.devices_read` and `callosum.devices_watch`: when that enrollment joined the account, from its enrollment ULID. Omitted when there is no id, the device is no longer in the account device list, or the id is not a canonical ULID. A computer removed and joined again gets its new, later time. |
| Reviewed phone operations | Added `harness.status` and `harness.install` of `thalamus-harness` to the list built into Callosum. |
| Proof of an account's key | `callosum.enroll` and `callosum.join_status` can be refused with `detail.reason` `account_key_unproven`: this computer couldn't check that the account's signing key comes from CortexKit. It needs a program that has CortexKit's root key; no release has it yet. |
| `consent.waits/v1` | A `consent/v1` request can wait for days, with `waits` and `replaces`, and then has the answer `expired` and the error `approval_plan_too_large`. It can carry `field_texts` and `field_directions` with or without `waits`. A request without these members gets the same card and the same answers as before. |
| `consent.strict/v1` | A signed yes to a settings card with `other_sections` is refused, control and invisible characters on the card are spelled out as `\u{…}`, and an answer that was never used counts again for ten minutes at most, only until another settings card was answered. |
| `device-names-v1` | Added `callosum.device_names`, a local-only query for `reserved:cingulate` that returns the display-filtered names and classes of paired devices for 1 to 100 fingerprints. |
| `tap-key-v1` | Added a second key for each device, which signs everyday lasting permissions without asking the person: `callosum.tap_key_register` and `callosum.tap_key_status` for paired phones and apps, and `callosum.local_tap_key_register` and `callosum.local_tap_key_status` for Alfonso on this computer. Both keys sign the statement: the registrations require `tap_key_signature` beside `signature`. The key book has the member `tap_devices` for modules that provide `fleet-guard-tap/v1`; everybody else gets the book without it. Approvals may read and watch the key book, and every reader gets the new members `box_id` and `fleet_id`, and `paired` in the rows of computers. An approval key that is or was a second key is refused as malformed. Grants signed with it reach their guard, which can answer `waiting` with the new reason `needs_check`. |
| Phone-acknowledged sealing keys | The phone supplies its own sealing key in `push.sender_key_ack`; the service's key is used only for older apps without an acknowledged key (§2, §7.2). Clarified that authenticated payload text is for display, not for taking action on an item (§6). |
| `push-targets-v2` | Added `complete` beside `targets`. An unreadable removal state still withholds the phone and now makes the list incomplete, whether the read fails before or after the hosted lookups. |
| `push-submit-vectors-v3.5`, `push-seal/v3` | Local submit accepts version 3 with the same size limits as version 2. The refusal of an unknown version has `detail.reason` `unknown_version`. Documented the AuthPSK frame, the phone's ack, the sender's seal choice and the `push-psk/v1` vault operations. The refusal of secret reads on other sessions comes with the quantum-safe link (§7.3). |
| `fleet-deny-v1` | "Don't allow" counts on all computers ([samples](../test-vectors/fleet-deny-v1/README.md)): the bucket keys `deny.<id>` and `lift.<id>`, `callosum.fleet_deny_sign`, the reason `deny_unknown`, and the capability `fleet-deny/v1`. `fleet.record_deliver` and `fleet.records_held` carry both kinds for a guard that declares them, which needs `cortexkit-fleet-records` 0.2.3. `callosum.fleet_record_status` can say `refused` for a deny that the vault will never sign. Records and replies for the other kinds are unchanged. |
| `hub-set-v3`, `hub-set-after-pairing/v1` | Added the optional `after_pairing` of `callosum.hub_set`: right after a person confirmed a pairing, the hub between the two computers is chosen without a second question ([samples](../test-vectors/hub-set-v4/README.md)). Requests without it are unchanged. |
| `device-approval-ops-v1.9` | Cancelling a removal (`callosum.device_approval_answer` with `kind: "removal"` and `decision: "cancel"`, and `callosum.device_removal_cancel`) asks the person to verify it's them, because it keeps a device in the account. An app that gave up after a few seconds needs the same patience as for an approval. No member changed. |
| `device-access-v1.6` | Saving or resetting device access asks the person to verify it's them if it turns actions back on. Preview replies add `asks` so an app can say so before saving. Give save and reset at least 300 seconds, as for an approval: the question stays open that long. |
| Sign-ins and keys on a desktop | An already paired Alfonso can list this computer's sign-ins and keys (`connectors.list`) with the existing Credential Vault, unless that access was switched off. The paired app can also call `manage.*` when the vault supports it ([fed-wire.md](fed-wire.md)). |
| `remote-providers-v1.4` | Added the optional `modules_known: false` to the rows of `callosum.remote_providers_read` and `callosum.remote_providers_watch`: nobody knows which modules that computer offers here. Absent when they are known. Both answer `fed_not_ready` until the stored lists were looked for after a start. |
| `introduce-v1.2` | Nothing in the operations. The new member `added` of `introduce_open` (fed-wire §3.12) says that an introduction comes from adding a computer with a code. |
| `introduce-v1.1` | The question of `callosum.remote_pairing_permission_set` says that phones can confirm things here, too. A question about an introduced computer (`callosum.introduce_ask`) doesn't go to devices that the introducing computer added or vouched for. No request or reply changed. |
| Pairing a device again | A device that another computer pairs again while it's paired here keeps its group and its switches. No member changed. |
| `devices-batch-left-out-v1` | Added the optional `batch_left_out` to the rows of `callosum.devices_read` and `callosum.devices_watch`: `older_version` or `too_many` for a connected computer that a pairing with all computers leaves out. Absent otherwise. |
| `devices-lets-us-add-v1` | Added optional `lets_us_add` (which devices the other computer says this one may add) and `our_app` (whether it kept this computer's Alfonso approval key) to paired computer rows in `callosum.devices_read` and `callosum.devices_watch`. Omission means unknown. See the [samples](../test-vectors/devices-lets-us-add-v1/README.md). |
| `devices-identity-in-use-v1` | Added the optional `self.identity_in_use_elsewhere` to `callosum.devices_read` and `callosum.devices_watch`: another computer uses this computer's identity. Absent otherwise. |
| `devices-computer-returned-v1` | `trust` in `callosum.devices_read` and `callosum.devices_watch` is `suspended` for a computer that has to be paired again because this computer was removed from the account and joined it again. It was `verified` before. No member is new. |
| `devices-local-network-v1.1` | Added the optional `self.local_network_name` beside `self.local_network`: the name of the macOS app that Callosum runs in, under which the person finds it in the system's settings. Absent for a plain program. |
| `join-enroll-v1` | Added `callosum.join_enroll`: it enrolls only Connected Devices, for a computer whose account machine key works already. `callosum.join_status` and `callosum.join_cancel` cover such a request with their usual replies. |
| `join-cancel-v1` | `callosum.join_cancel` takes an optional `enrollment_id` and then stops only the join saved under it. Without the member nothing changed. |
| `computers-read-v1.6` | The reply of `callosum.computers_read` for `reserved:engram` has the new member `removed`: the computers that were taken out of the account, with the time. Every other reply keeps its bytes. |
| `computers-read-v1.7` | Only `reserved:engram` can see the optional boolean `self` on `removed` rows. It is omitted unless the signed tombstone establishes the origin. Removal IDs and previous replies are unchanged. |
| `computers-read-v1.10` | Only `reserved:engram` gets `account_id` or `left_account_id` in `self`: the account that this computer is in, or the one that it left. Every other reply keeps its bytes. |
| `computers-read-v1.9` | Only `reserved:engram` can see the optional `"pair_again":true` on `computers` rows: the pairing is over for the other computer, and the two have to be paired again. Every other reply keeps its bytes. |
| `computers-read-v1.8` | Only `reserved:engram` can see the optional string `enrollment_id` on `self` and on `removed` rows, to distinguish a removed registration from a later registration of the same key. Every other reply keeps its bytes. |
| `computers-read-v1.5` | The rows of `callosum.computers_read` for `reserved:claustrum` have `connected` and `last_seen_ms`, with the same meaning as for `reserved:engram`. Every other reply keeps its bytes. |
| `computers-read-v1.4` | The rows of `callosum.computers_read` for `reserved:engram` have the optional member `introduced_by`: the computer whose introduction made the pairing. `verified_by_person` is `false` for such a computer. Two more modules may call it: `reserved:plexus` gets names and ids, and `reserved:entorhinal` gets those with `verified_by_person` and `introduced_by`. Every other reply keeps its bytes. |
| `introduce-v1` | A computer introduces two of its paired computers to each other: added `callosum.introduce`, `introduced_by` and `missing_links` in `callosum.devices_read` and `callosum.devices_watch`, `also_pairs` in `callosum.pairing_computer_watch`, `allow_introductions` in `callosum.pairing_computer_confirm`, and the optional `computer` in `callosum.remote_pairing_permission_set`. Requests without the new members mean what they meant before. |
| `app-version-v1` | Added the optional `app_version` to the rows of phones, simulators and apps in `callosum.devices_read` and `callosum.devices_watch`: the version that the device named last, and when. Rows without it keep their bytes. |
| `leaf-bridge-away-v1` | Added `detail.reason` to `fed_bridge_unsupported` of `callosum.leaf_bridge_open` while there is no session with the hub. The code is unchanged. |
| Leaf bridge dialing | Updated the dial order for `callosum.leaf_bridge_open` to let a hub with a direct route dial back, even without an account connection. The operation's request, reply and refusal bodies are unchanged. |
| Named `callosum.fleet_resync` | `callosum.fleet_resync` takes an optional `request`, and the `fleet.records_caught_up` that answers it carries the same one. Without it both keep their bytes. Announced as `fleet-resync-request/v1`. |
| Catching up after a return | `fleet.records_caught_up` isn't sent while a computer is outside its account. After its return it's sent again, and only when the other computers' records were read ([When "caught up" comes after a removal](#when-caught-up-comes-after-a-removal)). Its form is unchanged. The bucket `fleet-record-results` has the new keys `catch-up.<box id>` and `catch-up-<box id>.<box id>`, which readers of results pass over. Every Connected Devices keeps its group's revokes, denies and lifts and puts them on a hub that lacks them. |
| `returned-computer-card-v2` | The card of a returned computer has `words` beside its English texts if Approvals has `card-words/v1`, and a few of those are clearer. Everything else is as in `returned-computer-card-v1`. |
| `returned-computer-card-v1` | A returned computer can [ask to use the permissions anyway](#use-the-permissions-without-waiting-for-the-others), or a direct caller can make the same checked decision with `callosum.shared_permissions_use`. After a yes the form of `fleet.records_caught_up` is unchanged; it can also be sent without a hub. |
| Records for other computers | A guard with `fleet-guard-others/v1` in its manifest also gets the grants and revokes in its name that don't name this computer ([Records for other computers](#records-for-other-computers)). Every other guard gets the same calls as before. |
| `fleet-record-shown-v1`, `fleet-guard-shown/v1` | Opt-in `fleet.record_shown` gives the guard display-only grants with an unknown signer and a checked result from a paired computer named by the grant ([contract](#records-that-this-computer-cant-check), [samples](../test-vectors/fleet-record-shown-v1/README.md)). Without the capability, calls are unchanged. |
| `fleet-computers-v1`, `fleet-computers-read/v1` | Added `callosum.fleet_computers_read` for apps on this computer: which forms of shared settings the CortexKit service of each computer in the account can read ([Which computers can read a list of settings](#which-computers-can-read-a-list-of-settings)). The bucket `fleet-record-results` has the new keys `reads.<box id>`, which readers of results pass over. No other operation or record changes. |
| `paired-devices-v10` and `key-book-removed-v2` | The key book and the vault's paired-device read and watch carry `membership` (under `self` for the vault). It changes at removal and is absent while outside, so readers can distinguish a return to the same group even if they were stopped. The ck-bus reply is unchanged. |
| `paired-devices-v11` | The vault's paired-device read and watch may carry `direct_pairing: true` for a phone's current direct QR/code pairing. The ck-bus reply and permissions are unchanged. |
| `paired-devices-v12` | Only the vault gets `self.confirmed_account_id`, including while signed out if the computer isn't outside. |
| `key-book-first-computer-v1` | Samples only: the key book of a first computer, whose `null` comes with `membership`, before and after the vault's first key. |
| `key-book-removed-v3` | A sign-in to a different account hides the group and `membership` until the person confirms the move. |
| `shared-permissions-use-v1` | Requests and replies for confirming a move before or after joining, including a refusal and a reply with nothing to confirm. |
| `paired-devices-v9` | Added the optional member `returned` to the vault's `callosum.paired_devices_read` and `callosum.paired_devices_watch`: the removals that are over, because the device joined the account again and was paired again. Without such a device every reply keeps its bytes, and ck-bus's never has the member. |
| `paired-devices-v8` and `key-book-removed-v1` | A computer that was removed from its account stands outside the permissions that count on all of a person's computers until it is back in the same account. `fleet_id` in the key book is `null` meanwhile, also before the vault has answered, and `self` in the vault's `callosum.paired_devices_read` and `callosum.paired_devices_watch` has the optional member `removed_from_account`. All other replies keep their bytes. |
| `device-approval-ops-v1.7` | `callosum.device_approval_answer`, `callosum.device_remove` and `callosum.device_removal_cancel` have `detail.reason` `unconfirmed` if the signed decision went out and the service didn't confirm it: it may have counted. The codes are the ones that these operations had for it before. |
| `fleet-status-for-guards-v1`, `fleet-record-status-guards/v1` | A nonce-verified `fleet-guard/v1` module may call `callosum.fleet_record_status` and `callosum.fleet_record_status_watch` for records it issued ([Status for clients](#status-for-clients), [samples](../test-vectors/fleet-status-for-guards-v1/README.md)). Another issuer's record, or one whose issuer can't be determined, is `{id, digest, known: false}` and causes no watch notice. Approvals and direct callers keep their replies byte for byte. Both operations stay never federated. |
| `replacement/v1` | Added `callosum.replacement_read`, `callosum.replacement_watch` and `callosum.replacement_keep` ([Whether this computer was replaced](#whether-this-computer-was-replaced), [samples](../test-vectors/replacement-v1/README.md)): a removed computer that learned it was replaced by another of its computers serves and keeps that state locally, never federated. |
| `join-copy/v1` | Added read-only `callosum.join_copy` and optional `same_key` on replacement rows. |
| `account-devices/v1` | Added the local direct-only `callosum.account_devices_read` query ([The account's devices](#the-accounts-devices-callosumaccount_devices_read), [samples](../test-vectors/account-devices-v1/README.md)). |
| `cortexkit.causes/v1` | Added optional [causes](#causes) to local error replies and pairing results without changing the existing codes, messages or states. |
| `restore-status-v1` | Added [restore status and to-do tasks](#restore-status-and-to-do-tasks) for release-proven phones and paired Alfonso apps. The state and snapshots come from the CortexKit service. |
| `computer-page-v1` | Added the [computer page and four actions for paired production phones](#computer-page-and-actions-for-paired-phones), with recorded outcomes in `test-vectors/computer-page-v1/`. Local `callosum.unpair` removes the saved device and retires its roster row in one transaction. |
| `hub-move-v1`, `hub-move/v1` | Added `callosum.hub_move_read` and `callosum.hub_move` for direct callers: a change of the main computer that holds Fonso moves back until it is recorded ([contract](#changing-the-main-computer-while-no-fonso-moves-hub-movev1), [samples](../test-vectors/hub-move-v1/README.md)). `callosum.hub_set` is unchanged. |
| `hub-move-v2`, `hub-set-v5` | With activation enabled, both move and set use target-aware admission, including automatic choices and clear. `shown_main` accounts for the private role revision; revision zero keeps its old bytes ([move samples](../test-vectors/hub-move-v2/README.md), [set samples](../test-vectors/hub-set-v5/README.md)). |
| `hub-leave/v1` | Added direct-only `callosum.hub_leave`, local detachment and recovery, and `resume_hub` opt-in for the bus read and watch ([contract](#cancelling-an-unfinished-join-hub-leavev1), [samples](../test-vectors/hub-leave-v1/README.md)). This capability doesn't mean activation is enabled. |
