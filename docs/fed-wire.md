# fed-wire — the InterSUBC peer protocol (v1 draft)

**Status:** r6.14 adds §3.10, remote pairing: a paired computer can confirm a new phone or desktop app for another computer. The `remote-pair-v1` feature gates the computer control frames; separate Noise purposes carry the ceremony and status lookup. Earlier: r6.13 adds §3.9, leaf bridges: under the new computer-only `leaf-bridge-v1` feature, a computer carries its ck-bus NATS leaf link to the hub computer inside a short-lived second Noise session, switching to raw leaf bytes after a `bridge_ready` frame. It adds the `leaf_bridge` session kind and the `bridge_id` hello field (§6), three frame types (§5.1) and the bye code `fed_bridge_unavailable`; ordinary sessions are unchanged. Earlier: r6.12 adds the computer-only `hub` hello field (§6). Earlier: r6.11 records proven non-dispatch of ledgered calls (§8.5, §8.8) without new wire vocabulary or a hello feature. Earlier: r6.10 adds §3.8, computer pairing sessions: two computers pair by comparing a six-digit code that comes from a commit/reveal exchange inside a Noise IK session under its own prologue, `subc-fed/1 computer-pair`. It adds four frame types (§5.1), the bye code `fed_pairing_failed`, and the `computer-pairing-v1` vectors. The only change on other sessions is that the four new types are protocol violations there (§12). Earlier: r6.9 adds framed management calls: under the new `framed-calls-v1` feature, a management `call` may carry a raw binary payload after a JSON head (`framed: true`, §8.1), so a phone uploads large data without base64. A module declares which operations accept a payload and how large (`payload` in the catalog, §7.1); §8.3 defines how the framed body is parsed and authorized, its three new refusals before admission (`fed_bad_call` for bad framing, `fed_payload_not_accepted`, `fed_payload_too_large`) and the forwarded bytes. Sessions that don't negotiate the feature are unchanged, catalog bytes included. Earlier: r6.8 adds §3.7, share sessions: under the new `share-v1` feature, a phone's share extension can open a short-lived second session beside the app's own one and run a few management calls exactly once, without entering duplicate-session arbitration. It adds the hello's `session_kind` field (§6), three frame types (§5.1), share-call admission and settlement (§8.10), and new bye and error codes; ordinary sessions are unchanged. Earlier: r6.7 adds §8.9, subscriptions: under the new `subscribe-v1` feature, a paired origin can hold a live subscription to a serving module's watch operation and receive its change notices, instead of polling. It adds six frame types (§5.1), the `max_subscriptions` hello field and profile knob (§6, §13) and the catalog `delivery` field (§7.1); sessions that don't negotiate the feature are unchanged. Earlier: r6.4 adds §3.6, QR pairing sessions: a separate, strict mini-protocol behind an open pairing window. Ordinary sessions are unchanged. Earlier: r6.3, final after five adversarial review rounds. (r6.3 reserves `fed_` for fed-layer errors and wraps a module's squatting error; r6.2 adds audit retention; r5 plus two hardening amendments from the batch-4 audit loop: §8.7 restates `max_in_flight` as a serving-EXECUTION-concurrency bound, ledgered-background-inclusive; §7.2 adds per-peer catalog cardinality caps — normative Class-A wire caps with sender suppression, plus receiver-local Class-B resource guards. ENCODING-identical to r5 (no frame reshape, no new field) but NOT unconditionally additive in accepted behavior: an r5 peer that sends a catalog exceeding a Class-A cap — legal under r5's negotiated body cap alone — is closed by an r6 receiver as a protocol violator. r5↔r6 interoperability is therefore conditional on the r5 catalog already satisfying the r6 limits; real catalogs are KiB-scale, so this is a deliberate safety incompatibility affecting only degenerate legacy senders. r3 message ENCODING is unchanged on TCP; the sole behavioral exception is the §7.2 Class-A catalog tightening noted above, tracked as the one declared v1 exception in §11.)
**Owner:** FED (subc-federation). **Normative parents:** `subconscious/docs/subc-federation-design.md` v4.1 (locked decisions), plus callosum's internal charter and phase-2 plan (not published).
**Scope:** the wire protocol between two fed-modules over the WAN: Noise IK session establishment, catalog exchange, tool-call forwarding (tool + management surfaces), the at-most-once effect ledger, management subscriptions (§8.9), keepalive/partition.

Conventions: MUST/SHOULD/MAY per RFC 2119. "Origin" = the side forwarding a local consumer's call out; "serving" = the side executing it against its local subc. Every session is bidirectional — each side is origin for its own outbound calls and serving for the peer's.

---

**Changelog — r6.14:** add §3.10, remote pairing (`remote-pair-v1`), the
ceremony and status Noise purposes, closed headers (§5.1), refusal codes
(§8.5), limits (§10), and violations (§12). The §3.8 wire is unchanged.

**Changelog — r6.13:** add §3.9, leaf bridges (`leaf-bridge-v1`): the
`leaf_bridge` session kind and `bridge_id` hello field (§6), `bridge_ready`,
`bridge_request` and `bridge_refused` (§5.1), the bye code
`fed_bridge_unavailable`, the bridge limits (§10) and violations (§12).

**Changelog — r6.12:** add the optional computer-only `hub` hello announcement
(§6), carrying a convergent hub choice and the hub computer's TLS pin.

**Changelog — r6.11:** persist whole-call non-dispatch proofs as `not_dispatched`;
emit `fed_target_unavailable` only after durability, and answer status with
complete `not_found` without changing the wire vocabulary (§8.5, §8.8).

## 1. Invariants (inherited, restated as wire obligations)

- **I1 — sole WAN endpoint.** The fed-module is the only process that binds a non-loopback socket, and only the profile's `listen_addr`. subc-core on both machines is untouched and loopback-only.
- **I2 — fail-closed pre-auth.** Until a Noise session is established with a *pinned* peer static key, inbound bytes produce **no** response of any kind on failure: no error frame, no TCP RST timing oracle beyond close, no log line containing attacker-controlled bytes. Drop and close.
- **I3 — opaque bodies, with bounded durable retention.** Tool-call argument bodies cross the wire as opaque bytes. For forwarding, the fed-module parses only the v1 tool-call contract's routing fields (§8.3) for exposure enforcement; it never interprets or logs arguments or results. Persistence is limited to the receiving effect ledger's terminal bodies (§8.8) and the origin's deferred-call store. For a deferred call, the request body is stored from submit until the request becomes terminal, then deleted. A result body is kept only up to 1 MiB; a larger body is dropped, and `federation_call_status` reports its outcome and `result_size`. The store file is owner-only (0600).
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

### 2.0.1 WebSocket outer carrier (r5)

- A relay pipe MAY carry fed outer records over WebSocket **binary** messages instead of TCP bytes. The payload format inside each message is unchanged: one fed outer record remains `u32 len (LE) || payload`, where `payload` is one Noise message.
- **Framing invariant (normative): exactly ONE fed outer record per WebSocket binary message.** The receiver MUST validate `ws_message_len == 4 + length_prefix_value` before any bytes reach the Noise or fed-frame layers. The prefix is a consistency check, not the length source.
- Any mismatch is a typed framing failure and the carrier closes fail-loud: empty message, concatenated records in one message, prefix disagreement, or a record split across multiple WebSocket messages are all invalid. Receivers MUST NOT cross-message buffer, splice, or silently truncate.
- The carrier still speaks no plaintext application bytes: only the 4-byte outer length plus Noise handshake / transport payloads live inside the authenticated WebSocket binary messages.

### 2.1 Roles: who dials

- The profile designates the dialer: a peer entry with an `address` is dialed; a peer entry without one is awaited on `listen_addr`.
- If **both** sides have each other's address, the side with the **lexicographically lower 32-byte static public key** (byte-wise comparison) is the dialer. Both sides compute this identically; no negotiation.
- **Reconnect ownership:** ordinarily the dialer redials with exponential backoff (initial 1 s, cap 60 s, ±20 % jitter, unbounded attempts), and the responder does not dial on ordinary reconnect. After a rotation bye (§3.5), the first successor dial has no inserted delay; if it fails, backoff resumes from the initial delay. A responder that sent `bye {code:"fed_rekey_needed"}` MAY dial its successor over a dialable static or discovered direct candidate. Relay opening remains reserved for the lower-pubkey preferred initiator; a relay-only responder that is not preferred waits for the dialer's redial.
- **Simultaneous dial** (both dialed anyway, e.g. after a config change or a reconnect race): if two established sessions exist for the same peer static key, both sides keep one and close the other with `bye {code:"fed_duplicate_session"}`. The kept session is chosen in this order, after the §3.5 rotation rule: when both sessions' hellos carry `connection_attempt_id` (§6) and the ids differ, the **lower attempt id**, compared as unsigned bytes; otherwise the session whose **Noise initiator has the lower static public key**; and when both initiator keys are equal (the same side dialed both), the **incumbent** session. Deterministic on both ends; no thrash. "Newest" is never a criterion. A phone is always the Noise initiator and never arbitrates: it sends `connection_attempt_id` and accepts whichever session the computer keeps.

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
- **The one exception is an open QR pairing window (§3.6).** An unpinned initiator gets message 2 only if its message 1 proves the window's secret and every §3.6 check passes; otherwise this section's rule holds unchanged, and the initiator gets zero bytes.
- **The other exception is an open computer pairing window (§3.8).** The key it names gets message 2 only for a message 1 under the computer pairing prologue that passes every §3.8 check. That key is still not pinned for ordinary sessions, and every other key gets zero bytes.
- **Remote pairing is a separate exception (§3.10).** A named key may be admitted under the remote-pairing ceremony or status prologue only by that purpose's rules. Neither admission pins a key for ordinary sessions.

For QR, computer and remote pairing, Callosum makes the device admissible for ordinary sessions before reporting the grant when publication finishes within 10 seconds; otherwise it reports the durable grant and the device may need to retry.
- **Share sessions (§3.7) are pinned exactly like ordinary ones.** Nothing in the handshake tells them apart: a share session is an ordinary §3.1 handshake whose initiator's hello carries `session_kind: "share"` and no `connection_attempt_id` (§6).
- **Leaf bridges (§3.9) are pinned exactly like ordinary sessions too**, over a direct connection or a relay pipe: an ordinary §3.1 handshake whose initiator's hello carries `session_kind: "leaf_bridge"`.

### 3.4 Handshake hardening

- **Handshake timeout:** 10 s from TCP accept to handshake completion, else close.
- **Rate limits (responder):** per-source-IP token bucket on msg1 processing — default 6/min, burst 12 — applied **before** the DH work where the implementation allows; over-limit connections are closed unread. Global cap on concurrent half-open handshakes: 32; excess accepts are closed immediately.
- **Pre-auth memory bound:** at most one outer record buffer (≤ 64 KiB + 4) per half-open connection. Nothing is allocated per unauthenticated remote identity.
- Residual (documented, accepted for phase 1): IK requires the responder to do DH on msg1 to identify the initiator, so a flood forces some crypto work. WireGuard-style stateless cookies are a phase-4 (relay) item; the rate limiter is the phase-1 answer.

### 3.5 Session lifetime and rekey

- Noise transport nonces give per-message anti-replay within a session; sessions never resume — every (re)connect is a full handshake with fresh ephemerals, so cross-session replay is structurally impossible.
- **Rekey = drain, then redial.** At **2^32 transport messages sent** on either side, or **24 h age** on the dialer, rotation begins. Once the rotation trigger is applied, the session stops admitting new work, drains admitted effects until quiescence or the drain deadline, sends a rotation bye, and only then does the dialer begin a fresh handshake; sessions never resume.
- **Rotation drain (normative).** The single session in its drain window MAY carry `keepalive`, `bye`, `call_frame`, `call_cancel`, `effect_status`, `effect_status_result`, and `catalog`; a new inbound `call` before the bye is refused with a zero-dispatch `fed_busy` terminal. Admitted effects send their wire terminals before the bye when the drain reaches quiescence. The drain closes on quiescence or at `ledger_dispatch_max_ms + DRAIN_SETTLE_BUDGET_MS` from the trigger, whichever first, with `bye {code:"fed_rekey"}` from the dialer. If the session ends first, a ledgered effect's local dispatch continues per §8.7/§9 (permit and outcome persistence survive the session; reconciliation serves the truth). The §8.7 execution budget is scoped to the peer static key across the draining session and its successor.
- **Lost pure calls.** When a session ends without a reply to a pure call already written to it, whether by rotation or a plain close, the origin's local error MUST name the lost call with `[effect:<inc>:<seq>]`; a call that never reached the wire instead keeps the suffix-free terminal described below.
- **Subscriptions in the rotation drain (r6.7, `subscribe-v1` sessions only).** A subscription (§8.9) never finishes on its own, so a drain that waited for one would never reach quiescence. When the rotation trigger is applied, the serving side therefore ends every open subscription on the session with `end {reason:"rotating"}` BEFORE the drain begins, and the origin may resubscribe on the successor. Callosum's local re-export callers must reopen explicitly; callosum never resubscribes for them. A subscription the module has not yet accepted is answered `subscription_refused {code:"fed_target_unavailable"}` once the module answers; one whose `open` is already being sent gets that `open` followed by `end {reason:"rotating"}`. So, besides the types above, the drain window MAY carry `subscribe`, `unsubscribe`, `open`, `subscription_refused` and `end`:
  - a new `subscribe` before the bye is refused `fed_target_unavailable` with nothing dispatched;
  - an `unsubscribe` for a subscription that already ended is ignored without a frame;
  - no `notice` is written after its subscription's `end {reason:"rotating"}`.

  Subscriptions hold no §8.7 execution permit and no ledger row, so ending them is all the drain needs from them.
- **Responder-side rekey pressure:** the message threshold is tracked per side on its own send counter. When the responder reaches its threshold, it drains admitted work first and then sends `bye {code:"fed_rekey_needed"}`. The dialer treats that bye as a rotation trigger and redials with no inserted delay; it does not establish another session before the bye. After sending that bye, a responder with a dialable direct candidate MAY dial its successor under §2.1's relay-opening restriction.
- **Parked calls (origin side).** A call issued while the peer has no session able to carry it parks for the successor. This happens during a rotation gap, or in dormancy after an established session closed. A **mutating** call parks in mutation admission, before its effect id is minted, so it has no effect id and no send-log row. A **pure** call parks after minting its correlation effect id and, like every pure call, has no send-log row. No byte of a parked call is transmitted. When a call stops waiting without being handed to a session, it receives exactly one local terminal, never written to the wire, and that terminal carries no `[effect:…]` suffix:
  - `fed_busy` when the origin's parking capacity is full, or when the call has waited for the origin's parking budget: the profile `default_deadline_ms` (§13), measured monotonically from when the call began waiting and not reset on wake-up, redial, hello or recovery. Like the §8.7 capacity refusal, this `fed_busy` proves non-execution.
  - `fed_partition` when no successor becomes able to carry the call within `reconnect_grace_ms` of the origin entering dormancy. Failed dial attempts, hellos, recovery and further parked calls do not renew that deadline. During rotation, the drain has the trigger-anchored bound above, but the parking gate itself has no grace deadline until the origin enters dormancy after close processing (including when a successor fails activation after the closed rotating session is retired). Before that transition, a parked call is bounded by its own parking budget; entering dormancy starts the grace deadline without restarting that budget.

  A call that has been handed to a session (a mutating call's transmit token, or a pure call accepted by the session's send queue) is not parked; §9 governs it.
- A responder MUST tolerate **2** concurrent established sessions per pinned peer key for simultaneous dial or a successor arriving while a rotation-byed session is still closing. A session that has sent or received a rotation bye no longer counts as established for this cap or duplicate-session arbitration. A third concurrent established session from the same key is refused (close after handshake, `bye {code:"fed_duplicate_session"}`).
- **Share sessions are outside all of this (r6.8).** A share session (§3.7) is not an established session for the two-per-key cap, is never arbitrated against another session (neither the §2.1 initiator rule nor the `connection_attempt_id` rule applies to it), and is exempt from rotation: no message count or age triggers a rekey drain on it, and it never sends or expects a rotation bye. Its own lifetime bound (§3.7) ends it first.
- **Leaf bridges are outside all of this too (r6.13).** A bridge (§3.9) is not an established session for the two-per-key cap, is never arbitrated, and is exempt from rotation: after `bridge_ready` it carries no frames, so it can carry no rotation bye. A bridge whose send nonce reaches the hard backstop below closes, and ck-bus opens a new one.
- Hard backstop: a session whose send nonce would exceed 2^48 is closed immediately (never approached if rekey works; fail-loud if it doesn't).

### 3.6 Pairing sessions (QR pairing, v1)

A computer pairs a new phone by showing a QR code. The QR carries the computer's static key and a one-time 32-byte **window secret**; its byte layout, the parser's refusals and every derivation below are pinned by the `fed-pairing-v1` vectors (subconscious `vectors/fed-pairing-v1/`, tag `fed-pairing-v1`), which are normative for bytes. A pairing session exists only to pin keys: it carries no `hello`, no catalog and no calls.

- **Pattern:** `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s`, prologue `subc-fed/1` (§3.2), with empty payloads. Message 1 is exactly 96 bytes and message 2 exactly 48, as for §3.1. The PSK is HKDF-BLAKE2s over the window secret, salted with the computer's static public key, under the label `ck-fed-pair-v1`.
- **The window.** At most one window per computer. It has a single use and expires 5 minutes after it opens. The operator sets the device class and permission group when opening it, so nothing the phone sends chooses them. Opening a new window ends any session pending on the old one with `bye {code:"fed_pairing_expired"}`. A computer without a signed account device list (not enrolled with the rendezvous service) MUST NOT open a window.
- **Responder order (normative).** For every message 1, the computer:
  1. tries plain IK (§3.1) from a fresh Noise state; if that succeeds, the session is an ordinary session and nothing below applies;
  2. otherwise looks up window usability unconditionally and tries IKpsk1 from a fresh Noise state, using the open window's PSK only when the per-source and global failure limiters admit a trial and a window trial can be reserved; otherwise it uses a fixed dummy PSK, so a failed dial does the same DH, HKDF and AEAD work whether or not a window is open or a limiter refuses it; a dummy-PSK success is treated as a failure;
  3. if the tag verified, checks that the initiator's static key is a live, non-tombstoned device in the account's signed device list; if not, it sends nothing, leaves the window open, and records the attempt;
  4. claims the window atomically (in one durable transaction), so exactly one initiator can pass this step;
  5. only then sends message 2.
  Any failure before step 5 sends zero bytes, as in §3.3. Failures count against the per-source and global failure caps. A window trial is reserved only after both limiters admit it, before real-PSK work (including concurrent trials); a rate-limited dummy trial consumes no window trial and persists no window counter. An exhausted window cap also uses the same dummy work.
- **Timeouts.** §3.4's 10 s handshake timeout runs from accept and ends at message 2. §3.5 (rotation, session age, message counts) does not apply to pairing sessions.
- **Pending.** After message 2, the session waits for the operator to type the four confirmation words for at most **120 s** from the claim. The words are derived from BLAKE2s-256 over the ASCII label `ck-fed-pair-words-v1` followed by the 32-byte final handshake hash: the digest's first 44 bits, read big-endian, are four 11-bit indices, most significant first, into the BIP-39 English word list (`bip39-english.txt` in the vectors, SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`). Both sides compute them; the phone shows them and the operator types them on the computer. Neither side sends keepalives. The phone MUST NOT send any frame except the one `pairing_attestation` frame below; the computer drops any other frame it receives, dispatches nothing for it, and never extends the deadline because of it. The phone MUST NOT apply its normal staleness timeout here: it waits at least **130 s** after message 2 before treating silence as no answer.
- **Attestation (optional, r6.9).** A phone pairing as class `phone` MAY send one frame right after message 2, before the words are typed: `{"type":"pairing_attestation","key_id":"<base64url>","attestation":"<base64url>"}`, with no body and at most 16 KiB of header. `attestation` is the CBOR object from Apple App Attest `attestKey`, made with `clientDataHash = SHA-256(SHA-256("ckpair-attest-v1" || h))`, where `h` is the final IKpsk1 handshake hash (the same `h` the words come from). The computer verifies it offline as Apple specifies for servers: the `x5c` chain to Apple's App Attestation root, the nonce extension `1.2.840.113635.100.8.2` equal to `SHA-256(authData || clientDataHash)`, `key_id` equal to SHA-256 of the leaf's public key and to `authData.credentialId`, `rpIdHash` equal to SHA-256 of the computer's configured App ID, `signCount` 0, and `aaguid` `appattest` followed by seven zero bytes (production). Certificate validity periods are not checked against the computer's clock. On success, the roster row records the attested public key, counter 0 and `build_class: production`. A missing, malformed, oversized, second or failing attestation never fails the pairing: it completes under the operator's class and group with no `build_class`. The frame chooses nothing: class and group stay the operator's. A computer that predates it drops it under the pending rule, so the frame needs no new QR version.

  App Attest is the iOS release-build proof; Android has none yet, and an Android counterpart (Android key attestation or Play Integrity) is future work. Until then, an Android phone pairs and works as class `phone` without the release-build mark.
- **Attest-only windows.** A computer MAY open a window only to record a release-build proof for a phone it has already paired, so the phone need not be unpaired to prove its build. The window names that phone's static key. At the claim, besides being a live account device, the initiator's static key MUST equal the named key; any other key is refused exactly as a device off the account is (zero bytes, the window stays open, the attempt is recorded). Pending, attestation and the words work as above. On confirmation the computer records only the proof (the attested key, counter 0 and `build_class: production`) on the phone's existing roster row, after checking in the same transaction that the row is still verified, of class `phone` and not tombstoned; class, group, keys and the pairing itself are unchanged. With no verified proof, or when that check fails, nothing is recorded and the result is `bye {code:"fed_pairing_declined"}`. The QR payload and every frame are the same as for a new pairing, so the phone sees no difference and needs no change.
- **Result.** The computer's only frame on a pairing session is the result:
  - `{"type":"pairing_result","outcome":"granted"}`, with no body, sent only after the phone is durably rostered under the window's class and group. The computer then closes the transport; the phone sends no `bye`. Later sessions are ordinary §3.1 dials.
  - `bye {code:"fed_pairing_declined"}`: the operator declined, or typed words that didn't match.
  - `bye {code:"fed_pairing_expired"}`: no decision within 120 s, or a newer window replaced this one.
  Both byes have no body and no `message`. With no frame at all, the phone treats the attempt as no answer: a wrong, expired or used secret and an unreachable computer look the same by design.
- **Strictness (exception to §5's additive rule).** On a pairing session, any frame from the computer other than those three, unknown fields on `pairing_result`, an `outcome` other than `granted`, or a nonzero `body_len` is a protocol violation, and the phone closes without pinning. So is a `bye` whose `code` is not `fed_pairing_declined` or `fed_pairing_expired`, or that carries any field besides `type` and `code`; that includes `fed_goodbye` and `fed_rekey`, because a session that never exchanged `hello` has no ordinary close codes. A `pairing_result` on an ordinary session is a protocol violation (§12). New computer-to-phone pairing vocabulary comes with a new QR version, never as an additive field. A phone-to-computer frame may be added under the same QR version only when computers that predate it drop it under the pending rule, as `pairing_attestation` is.

### 3.6.1 Session assertion (r6.9)

On an ordinary session with a computer that recorded an attested key at pairing, the phone MAY send `{"type":"session_assertion","assertion":"<base64url>"}` as its **first frame after `hello`**, with no body. `assertion` is the CBOR object from App Attest `generateAssertion`, made with `clientDataHash = SHA-256(SHA-256("ck-session-assert-v1" || h))`, where `h` is this session's IK handshake hash. The computer checks the signature by the recorded key over `SHA-256(authenticatorData || clientDataHash)`, the `rpIdHash`, and a counter strictly greater than the recorded one, and it records the new counter durably before using the result. Only then do this session's local routes carry `build_class: production` in their bind (§8.4). If any other frame arrives first, the frame is malformed, or a check fails, the session has no `build_class` for its whole life; the session itself is unaffected and no error is sent. A second `session_assertion`, or one on a share session, is ignored. A computer that predates this ignores the unknown frame type after `hello` (§5.1), so no hello feature is needed. `build_class` is read only by the local daemon's operator-confirmation shortcut, never by modules, and it never changes the device's class.

### 3.7 Share sessions (r6.8, requires `share-v1`)

A share session is a short-lived second session from a phone to a paired computer, opened by a process that is not the phone's app (for example, the share extension on iOS) while the app may hold its own ordinary session to the same computer. It exists to run a few management calls, each at most once, without disturbing the app's session. It carries no catalog, no `call` and no subscription. The serving side is the computer; the phone only dials. The roster class `app` is distinct from `phone` and never receives phone-only or computer-only vault authority on a share session.

Its limits are named in §10 and their values appear only there. The share-v1 vectors (`test-vectors/share-v1/`) remain normative for v1. The `share-v2-vectors-v1.0` vectors (`test-vectors/share-v2/`) add v2 framing, negotiation, budgets and record cases.

**Discovery.**
- A computer lists `share-v1` in **every** hello it sends (§6) once the boot sweep succeeds (§8.10 Restart), even before its local catalog loads. A computer implementing share-v2 also lists `share-v2` once that catalog has loaded. Before the sweep succeeds it omits both.
- The phone records, per computer, whether that computer's latest hello listed `share-v1`, somewhere both of its processes can read (for example, the App Group on iOS). It opens share sessions only to computers recorded as listing it. A share whose id has no rule-T mark (below) and whose computer is not recorded as listing `share-v1` goes the ordinary way instead; a marked id never does.

**The share hello.**
- The phone requests v2 by listing `share-v2`. A share session uses v2 rules only when both the hello the computer sent and the hello it received list `share-v2`. Otherwise it uses exactly the v1 rules. `share-v2` permits §8.1 framing on share calls without negotiating `framed-calls-v1`; the app's ordinary-session negotiation has no effect here.
- The phone (always the Noise initiator) sends an ordinary §6 hello with `session_kind: "share"`, and MUST NOT include `connection_attempt_id`. The other fields carry the app's persisted values (`incarnation`, `ledger_epoch`), so that a computer predating r6.8 can read it as an ordinary hello. A computer that understands `session_kind` ignores the share hello's `incarnation`, `ledger_epoch`, `key_record` and `key_record_seen`, and never stores them.
- A share hello that carries `connection_attempt_id`, and a hello whose `session_kind` is anything other than the string `"share"`, are refused with `bye {code:"fed_limits_unsupported"}` and closed (§6). Neither is ever arbitrated.
- A hello with `session_kind: "share"` from the Noise responder is a protocol violation (§12). Pairing sessions (§3.6) carry no hello at all.
- Without `session_kind`, a session is ordinary, exactly as before r6.8. A phone that predates r6.8 therefore gets ordinary sessions from an r6.8 computer.
- *Non-normative: a computer predating r6.8* ignores `session_kind` and treats a share hello as an ordinary session. With no `connection_attempt_id`, §2.1 arbitration falls to the initiator-key tie-break. When the app's session was also dialed by the phone, both initiator keys are the phone's, the incumbent session wins, and the share session gets `fed_duplicate_session`. When the app's session was dialed by the computer over a relay, the keys differ, and the share session may win and cut the app's session once (the app redials). This happens only when the phone's `share-v1` record is stale for a computer that has dropped back below r6.8; the promise that a share session never cuts the app's session is made only for computers that currently list `share-v1`.

**The ready gate.** Both hellos are sent at once (§6), so the computer cannot answer a share request in its hello. After both hellos it sends exactly one of:
- `share_ready`: the computer took the peer's share slot (below), and calls may follow;
- `bye {code:"fed_share_unsupported_transport"}`: the session arrived over a relay pipe (§2.0.1). Share sessions run only on direct connections; v2 does not change the transport rule;
- `bye {code:"fed_share_unavailable"}`: the computer cannot serve share sessions now (§8.10 Restart).

The phone MUST NOT send any frame other than `keepalive` or `bye` before `share_ready`. When the computer's hello lacks `share-v1`, the phone closes without sending any frame. The phone treats a session that closes before `share_ready`, for any reason, as "not attempted on this session"; rule T says what that allows.

**Frames on a share session.** Only these types are legal, in these directions:
- `share_ready`: computer → phone, once, first after the hellos;
- `share_call`: phone → computer, only after `share_ready`;
- `share_result`: computer → phone, one per `share_call`;
- `keepalive` and `bye`: both directions.

Any other type, including a type the receiver doesn't know, is a protocol violation on a share session. This is a deliberate exception to §5's unknown-type rule: share vocabulary grows by a new feature. No catalog is exchanged (§7.1 does not apply). On an ordinary session, `share_ready`, `share_call` and `share_result` are protocol violations (§12).

Headers (bodies in §5.1):

```
{"type":"share_ready"}
{"type":"share_call","share_id":"0192f3a4-5b6c-7d8e-9f01-23456789abcd","module":"alfonso-core"}
   body: {"method":"messages.send","params":{"text":"hello"}}
{"type":"share_result","share_id":"0192f3a4-5b6c-7d8e-9f01-23456789abcd","k":"error","never_ran":true}
   body: {"code":"fed_busy","message":"no capacity for a share call"}
```

- **Closed headers.** Each share header has exactly the members shown: `share_ready` has only `type`; `share_call` has `type`, `share_id` and `module`; `share_result` has `type`, `share_id`, `k` and optionally `never_ran`. On a v2 session only, `share_call` may also carry `framed: true`. Absent means unframed. `framed: false`, a non-boolean, or any `framed` member on v1 is a header-schema violation (§12), as is any other missing, extra or invalid member.
- **`share_id`** is a canonical UUIDv7: 36 characters, lowercase hex, hyphenated 8-4-4-4-12, version digit `7`, variant digit `8`, `9`, `a` or `b`. Any other spelling, including uppercase or braces, is a violation, so one id has exactly one wire form. The phone mints one per share per target computer, and persists it before the first write (rule T). Its first 48 bits are a Unix time in milliseconds, which §8.10 admission reads.
- **`module`** follows the same rule as `subscribe`'s `module` (§5.1): 1–128 printable ASCII bytes, no `:`, no `.`, no whitespace. The body is the management call `{"method": …, "params": …}`, parsed, checked and re-serialized under §8.3; the operation is the parsed `method`. There is no operation member in the header, so nothing can name one operation and run another. A body that fails the §8.3 parse is answered `error fed_bad_call`, not a violation.
- **`k`** is `response` (the module's recorded response), `error` (the module's recorded error, rewrapped under §8.5, or a federation refusal), or `in_progress` (another attempt of this id is still running; the answer for this request on this session is final, and the phone resends later under the same id).
- **`never_ran`** is absent, or the JSON value `true` on a `k:"error"`. `never_ran: false`, any non-boolean, and `never_ran` on `response` or `in_progress` are violations. `never_ran: true` is the computer's own proof that no attempt of this `share_id` has ever run (§8.10). It is never set on `fed_bad_call`, `fed_dispatch_ambiguous`, `fed_share_id_conflict`, `fed_share_expired_id`, `fed_share_outcome_withheld`, or on any error whose `code` does not start with `fed_` (a module error proves the module ran); a `share_result` that carries it there is a violation.
- **Bodies.** `share_ready` and `in_progress` have none. An `error` body is the §8.5 error object: §5.0 strict JSON with a non-empty string `code` and, if present, a string `message`; anything else is a violation. A `response` body is the module's recorded bytes, verbatim. A framed share body uses the §8.1 layout: a big-endian head length, the management-call head, then raw payload. The caps are checked against the declared length before buffering (§5): `SHARE_FRAMED_BODY_MAX` for a framed `share_call`, `SHARE_CALL_BODY_MAX` for an unframed one and `SHARE_RESULT_BODY_MAX` for `share_result`, each also bounded by the receiver's announced `max_body_bytes`.

**Calls, lifetime and limits.**
- The phone sends at most `SHARE_CALLS_MAX` `share_call`s per session, one at a time: it MUST wait for each `share_result` before sending the next. A `share_call` while another is unanswered, or past the limit, is a protocol violation.
- On v2, `SHARE_V2_CALLS_MAX` and `SHARE_V2_LIFETIME` replace `SHARE_CALLS_MAX` and `SHARE_LIFETIME`. The sum of declared `share_call` body lengths MUST NOT exceed `SHARE_V2_BYTES_MAX`. Every received call counts, including replays and refusals, and framing bytes count. The computer checks both budgets and the one-outstanding rule at the declared length, before buffering. Exceeding either budget is a §12 violation.
- A share session lives `SHARE_LIFETIME` from `share_ready`. At that point the computer admits no new call, lets the outstanding one reach its `share_result`, and sends `bye {code:"fed_share_expired"}`. A call that arrives after the lifetime gets no `share_result`. The phone closes with `bye {code:"fed_share_done"}` after its last result.
- §9 keepalive and staleness apply as on any session. Rotation does not (§3.5).
- **One share slot per peer key; the newest wins.** A new share session from a key that already has one replaces it, and the older one gets `bye {code:"fed_share_replaced"}`. Calls the older session admitted keep running to their recorded outcome (§8.10). A killed extension's leftover connection therefore can't block the app taking over.
- A share session changes nothing about the peer's ordinary session: it does not enter arbitration (§3.5), count toward the two-per-key cap, occupy or replace the ordinary session's slot, touch its recovery or catalog state, resize its §8.7 budget (the share hello's `max_in_flight` is ignored), or count toward its subscriptions. Closing a share session runs none of the ordinary close path: no dial backoff, no admission close, no partition handling.
- Revocation, key change, peer removal, suspension and shutdown close the share slot exactly as they close the ordinary session. A call already dispatched still runs to its true outcome and is recorded (§8.10).
- **Epoch binding.** A share session is bound to the serving-store epoch the computer's own hello announced (`ledger_epoch`, §8.8). If that epoch changes while the session is open (a restore), the computer closes the session; a call admitted under the old epoch is recorded against that epoch's store or reported ambiguous.
- Opening a share session is limited only by the §3.4 per-source msg1 bucket; newest-wins and `SHARE_PERMITS_MAX` (§8.10) bound the rest. A computer SHOULD queue at least `SHARE_ACCEPT_QUEUE` authenticated connections per peer, so a share dial, an app redial and a rotation successor fit together. The queue fills before the hello is read, so this is headroom, not isolation.
- Before buffering a framed share body the computer reserves twice its declared length against `SHARE_PEER_BYTES_MAX`, shared across all share sessions and detached calls of that phone key. The pool is exactly 4 × `SHARE_FRAMED_BODY_MAX`; each reservation covers the raw body and its canonical copy. If room is unavailable it stops reading until room frees; this is backpressure, not a violation. The reservation lasts until the call ends, including on panic or replacement. The raw body is freed once its canonical body is built. Unframed bodies never wait on this pool. Ordinary calls use their own budget.
- While writing a `share_call` body, the phone MUST NOT apply an outbound-progress deadline shorter than 2 × `SHARE_STORE_BOUND` + `SHARE_DISPATCH_BOUND`, because the computer may withhold reads that long. The computer continues sending keepalives while it withholds reads.
- The phone normally switches sessions with nothing outstanding. After a drop its first call on the new session is a replay of the outstanding id, with identical head and payload. Replacement and close give no admission-timing promise; lookup resolves the id. After `in_progress` the phone waits at least `SHARE_STORE_BOUND + SHARE_DISPATCH_BOUND` before replaying. It MUST NOT start a large call close to the session's lifetime.

**Exposure (wire view).** A share call is allowed only when its `(module, method)` is listed in the peer's expose profile under `share_operations` **and** passes the ordinary §8.3 exposure check for that peer. The full rule is in §8.10.

**The once-only contract, as the wire sees it.**
- A share call reaches the module at most once per (phone static key, `share_id`, serving-store epoch). That holds across kills, resends, two share sessions at once, the app taking over, pruning (even with the computer's clock stepped back), and a restart of the computer. Like §8.8, it cannot see a same-epoch rollback of the store; every supported restore path mints a new epoch.
- Every `share_call` gets exactly one of: the module's recorded answer (`response`, or an `error` that isn't a federation refusal), a refusal with `never_ran: true`, or an answer that leaves the outcome unknown (any other refusal, `in_progress`, or no answer at all). The computer never runs a share call twice to resolve an unknown.
- A resend uses the same `share_id` and the same `module` and body. The phone persists the computer's hello `ledger_epoch` with each id and resends only to a computer announcing that same epoch; under any other epoch the id's outcome is unknown and it is never resent.

**Disposition table (the phone's obligation).** The phone MUST treat each answer to an attempt as follows. A "refusal" is an `error` whose `code` starts with `fed_`; a module error is any other `error`.

| answer | phone outcome |
|---|---|
| `response` | sent |
| `error`, module error (rewrapped under §8.5) | sent: the module ran, and its answer is shown |
| `error` `fed_share_outcome_withheld` | sent: the module ran, and its answer is unavailable |
| any refusal with `never_ran: true`, on the newest claim | refused: no attempt of this id ran, and the id may move to the outbox |
| any answer on a superseded claim | discarded |
| any refusal without `never_ran` (`fed_busy`, `fed_not_exposed`, `fed_target_unavailable`, `fed_unknown_module`, `fed_bad_call`, `fed_share_expired_id`, or a code the phone doesn't know) | unknown (report as sent), because an earlier attempt may have run |
| `error` `fed_share_id_conflict` | unknown (report as sent): a phone bug, so the id is never reused |
| `error` `fed_dispatch_ambiguous` | unknown (report as sent) |
| `in_progress` | unknown (report as sent); resend later under the same id |
| session closed after the mark, before a `share_result` | unknown (report as sent) |
| session closed before `share_ready`, no mark for this id | the id goes to the outbox |
| session closed before `share_ready`, id already marked | unknown; retry only as a share |

**Rule T: the app taking over (the phone's obligation).**
- **The mark.** Before an attempt writes the first byte of a `share_call`, the phone durably records for that `share_id`: the transport mode `share`, the destination computer's static key, the phone's own static key, the immutable request (`module` and body), and the computer's `ledger_epoch`. From then on, every retry of that id, by either of the phone's processes, goes **only** through a share session under the same id, to the same computer, with the same own key and epoch. That holds even if the computer's `share-v1` record later changes, the app restarts, or a later session closes before `share_ready`. A silent close after the mark is unknown, never permission to use the ordinary session. A change of the phone's own key, like a change of epoch, leaves the id unknown and never resent.
- **Attempt claims.** The phone keeps a claim counter per id, in storage both processes share. Every attempt, from either process, takes a new claim under one lock before it writes, and moving an id to the outbox takes the same lock. An answer is acted on only if its claim is still the newest for that id; an answer to a superseded claim is discarded. A delayed refusal from an older attempt therefore can't be read after a newer attempt was admitted.
- **The outbox fallback** applies only to an id with no mark, or to a marked id whose answer carried `never_ran: true` **and** belongs to the newest claim, checked and acted on under that same lock. Such an id may move to the app's outbox and travel as an ordinary call under the module's own idempotency ids. So a share that reaches a computer as a share has exactly one record there, and the at-most-once promise doesn't depend on module-side deduplication.

**Framed marks and discovery (the phone's obligations).**
- A framed mark also stores `{ref, sha256, framed}`. The payload is an immutable shared-store file (an App Group file on iOS) named by its SHA-256. The phone retains it until the id resolves or its resend horizon passes. A replay preserves the module, canonical head and payload. A marked framed id is sent only when both hellos list `share-v2`; otherwise the phone sends nothing for it and it remains unknown.
- Share sessions carry no catalog. The app learns payload declarations from its ordinary session's catalog, with `framed-calls-v1` negotiated, and publishes `{module, method, max_bytes}` with each share target. The extension frames only operations with such a declaration. Unframed calls need none.
- Before marking, the extension checks that the payload is at most the declaration's `max_bytes` and the whole framed body is at most `min(max_body_bytes, SHARE_FRAMED_BODY_MAX)`, using the computer's announced receive cap. It mints each id just before marking so a slow upload stays within `SHARE_ID_WINDOW`.

**Share-started uploads (the phone's obligations).**
- The phone keeps one upload record in the same shared ledger, under the same lock as its per-id entries. It holds ordered member slots for begin, chunks and finish, and names the visible call: `upload.finish` for Thalamus/Occipital, `messages.send` for core. Each slot gets its id just before marking. The visible call is sent only when every earlier member's newest outcome is exactly `sent`. An unknown member is resolved by replay, never skipped.
- Upload member ids never use Rule T's outbox fallback above, even on a refusal with `never_ran: true`. Neither process sends them as ordinary calls. A member refused with `never_ran: true` is retried as a share under the same id, or the upload is abandoned. `fed_payload_not_accepted` and `fed_payload_too_large` abandon the upload, since replaying those bytes cannot help. The app MAY continue a share-started upload, through share sessions only.
- Abandoning is allowed only while the visible call has no mark or the answer to its highest claim counter carried `never_ran: true`, checked under the ledger lock. Abandon and fence is one transaction under the ledger lock, as is claiming a member. Abandoning sets its own fence flag, fences every minted member id, and prevents minting unfilled slots. Only then may the app restart the photo through a new begin with all-new ids. An unknown visible call is reported as sent and never restarted.
- Upload records and the new mark fields are optional ledger-version-2 fields; version-1 ledgers MUST still decode. Outbox operations MUST refuse every id belonging to an upload.
- An operation with a payload listed in `share_operations` MUST belong to a module that expires abandoned uploads within a documented lifetime and storage limit. For the upload operations listed today, `occipital` and `thalamus-harness` `upload.*`, the owners document: an unfinished upload expires 24 h after `upload.begin` (chunks don't extend it), a cleanup pass every 10 minutes deletes its partial data, a late `upload.chunk` or `upload.finish` is refused `upload_expired`, one upload declares at most 2 GiB, and `upload.begin` and `upload.finish` are refused `disk_floor` unless 20 GiB stays free. Every listed operation MUST reply with JSON within `SHARE_RESULT_BODY_MAX`; begin's reply carries the upload id. The promise is at most once per id, not exactly once per photo.

### 3.8 Computer pairing sessions (r6.10)

Two computers pair by comparing a six-digit code, one screen each. The §13.1 code can't be shortened to six digits: it hashes the two static keys, which come from the account's device list, and a cloud that swaps a key can grind fresh keys offline until a short code matches. Nor can the handshake hash alone carry it: a man in the middle chooses its own ephemeral in each of the two handshakes it relays, after seeing the honest side's, and can grind until the codes agree. A computer pairing session therefore derives the code from a commit/reveal exchange: the dialer commits to a random nonce before it sees the acceptor's, so a man in the middle must commit before it learns what it would need to match, and gets one blind guess (10^-6) per run.

The `computer-pairing-v1` vectors (`test-vectors/computer-pairing-v1/`) are normative for the bytes of the derivations, the role rule and the frames below. Their state-machine cases describe the window rules for implementations to replay. A computer pairing session exists only to pin keys: it carries no `hello`, no catalog and no calls. Only computers run it; a phone pairs by §3.6.

- **Pattern and prologue.** `Noise_IK_25519_ChaChaPoly_BLAKE2s` (§3.1) with empty payloads, under the prologue `subc-fed/1 computer-pair` (ASCII, 24 bytes, no NUL) instead of §3.2's. Message 1 is exactly 96 bytes and message 2 exactly 48. The prologue keeps a pairing session from ever being taken for an ordinary one, in either direction: a message 1 made under one prologue fails the other's handshake.
- **The window.** An operator opens a window naming the other computer by its static key, picked from the account's signed device list.
  - **One at a time.** A computer has at most one computer pairing window. It has a single use and expires 5 minutes after it opens. Opening a new one ends the old one.
  - **What it admits.** Exactly one key, the named one, and only for a computer pairing session. Every other key still gets zero bytes (§3.3).
  - **What it grants.** Nothing by itself. The class is always `computer` and the peer gets no permission group; sharing is turned on separately.
  - **Who may open one.** Only a computer enrolled with the rendezvous service, with a signed account device list.
  - **Not itself.** A window naming this computer's own static key is refused when it is opened, and so is a message 1 carrying that key.
  - **What it pins at open.** The target key, the role it implies (below), the window's generation, and the target's registry coordinates as of opening: its supersession generation and that it is a live, non-tombstoned device. The grant compares against these (Confirmation).
- **Who dials (frozen).** The computer whose static public key is lower, compared as unsigned bytes from the first, is the dialer (the Noise initiator, `I`); the other is the acceptor (`R`). Equal keys are the own-key case above and are refused. The role is computed once, from the pinned key, when the window opens, and both ends enforce it: a dialer answers every inbound computer pairing message 1 with zero bytes, and an acceptor never dials. The dialer dials the target's candidates (static and discovered direct addresses, and the relay, §2.0.1) until one attempt owns the window (rule 2 below), then stops. While a window is open, a relay grant is admitted for the key it names, as for a rostered peer.
  - A registry that lies to both computers can make both of them dialers, or both acceptors. That ends with no pairing, never a weaker one: the one-guess bound holds for every combination of roles.
- **Listener discipline.** The acceptor's listener is the ordinary one: §3.4's handshake deadline, half-open cap and per-source bucket apply, and failures count against the same per-source and global failure limiters as §3.6. A message 1 that §3.6 steps 1 and 2 both reject is tried once more, under the computer pairing prologue from a fresh Noise state, whether or not a computer pairing window is open. Every failure in the responder order below sends zero bytes and takes the same path, with no early exit that depends on whether a window is open or which key it names. Zero bytes isn't zero work: IK's DH is unavoidable, and the limits are the resource bound.
- **Responder order (normative).** For a message 1 under the computer pairing prologue, the acceptor:
  1. processes the **whole** of message 1, including the final payload tag and the low-order rejection of the initiator's static key (§13). Decrypting the static field alone proves nothing;
  2. checks that its open computer pairing window, in the acceptor role, names exactly that initiator key, that the key is not its own, and that the key is still a live, non-tombstoned device in the signed account device list;
  3. takes a **provisional hold** on the window: at most one hold per window at a time. The hold is released when the connection ends, or when §3.4's 10 s deadline from accept passes without a `pair_commit`;
  4. only then sends message 2.

  Anything else gets zero bytes (§3.3). A hold is not a claim: it doesn't consume the window, and the window's generation and owner are unchanged when it lapses.
- **The claim waits for `pair_commit`.** IK message 1 is replayable (§3.1). Someone who recorded an earlier pairing message 1 from the named key can replay it and get message 2, which tells them that a window naming that key is open. They can't send `pair_commit`, which travels under the transport keys and needs the initiator's ephemeral private key, so their hold lapses. The window is claimed only when a transport-authenticated `pair_commit` arrives on the held session (rule 2). The remaining oracle, that a replay shows a window naming that key is open, is accepted.
- **Timeouts.** On the acceptor, §3.4's 10 s deadline runs from accept to the claim, so `pair_commit` must arrive within it. Confirmation has 120 s from the claim. §3.5 (rotation, session age, message counts) doesn't apply, and neither side sends keepalives.

**The exchange.** After message 2, each step is one frame:

| step | sender | frame | content |
|---|---|---|---|
| 1 | dialer (I) | `pair_commit` | `c = BLAKE2s-256("ck-cpair-commit-v1" ‖ h ‖ N_I ‖ mid_I)` |
| 2 | acceptor (R) | `pair_nonce` | `N_R`, `mid_R` |
| 3 | I | `pair_reveal` | `N_I`, `mid_I` |
| 4 | R | — | checks the reveal against `c`; a mismatch ends both sides with `fed_pairing_failed` |

Both sides then compute and show the code, and each sends one `pair_confirm` when its operator answers (Confirmation).

- `h` is the 32-byte final handshake hash after message 2. It binds both static keys as each side saw them, and both ephemerals.
- `N_I` and `N_R` are 32 random bytes each (rule 1).
- `mid_I` and `mid_R` are the sender's 16-byte machine id, the id its hellos carry (§6). It is bound so the roster record names the machine, and it authorises nothing.
- **Encoding.** Unkeyed BLAKE2s-256 (no key, salt or personalisation), ASCII labels without terminators, and raw bytes throughout, never hex. The commitment input is 98 bytes and the code input 144.
- **The code.** Both sides compute

  `code = BE_u64(BLAKE2s-256("ck-cpair-code-v1" ‖ h ‖ N_I ‖ N_R ‖ mid_I ‖ mid_R)[0..8]) mod 10^6`

  That is, the digest's first 8 bytes are read as a big-endian unsigned integer and reduced modulo 10^6. `I` is always the dialer and `R` the acceptor, on both ends; nothing is sorted. The code is shown as two zero-padded groups of three digits separated by one space, for example `082 917`; `000 642` and `000 000` are codes too. The most likely code has probability below 10^-6 + 2^-64.
- **Nonce check.** A side that receives a peer nonce equal to its own nonce for the attempt ends the attempt with `fed_pairing_failed`. Fresh draws never collide, so equal nonces mean a broken random source or a reflected frame.

**Frames.** Every frame on a computer pairing session has one of these headers, and `body_len` 0:

```
{"type":"pair_commit","commit":"<64 hex>"}
{"type":"pair_nonce","nonce":"<64 hex>","machine_id":"<32 hex>"}
{"type":"pair_reveal","nonce":"<64 hex>","machine_id":"<32 hex>"}
{"type":"pair_confirm","match":true}
{"type":"pairing_result","outcome":"granted"}
{"type":"bye","code":"fed_pairing_failed"}
```

- **Closed headers.** Each header has exactly the members shown:
  - `commit` is `c`, and `nonce` is the sender's nonce, each as 64 lowercase hex characters;
  - `machine_id` is 32 lowercase hex characters, as in §6;
  - `match` is a JSON boolean;
  - `outcome` is only `granted`;
  - a `bye`'s `code` is exactly one of `fed_pairing_failed`, `fed_pairing_declined` and `fed_pairing_expired`, and a `bye` carries no `message`.

  The header is §5.0 strict JSON of at most 512 bytes; a larger `header_len` is refused before any header byte is buffered. A receiver accepts the members in any order and with JSON whitespace. A sender writes them in the order shown, without whitespace, which is the form the vectors call canonical.
- **Order and direction.**
  - The dialer's first frame is `pair_commit`, sent only after it owns the window (rule 2).
  - The acceptor sends `pair_nonce` only after it receives `pair_commit` and durably marks the window consumed (rule 3).
  - The dialer sends `pair_reveal` only after it receives `pair_nonce` and durably marks its own window consumed.
  - Each side sends exactly one `pair_confirm`, and only after it shows the code: the dialer after sending `pair_reveal`, the acceptor after the reveal matched `c`.
  - Each side sends `pairing_result` at most once, after the Confirmation rules below.
  - Either side may send `bye` at any point after message 2; it ends the session.

**One exchange per window (normative).** A man in the middle could see that the two codes differ and abort both sessions before either screen shows a code, then try again. A window therefore allows exactly one exchange. Nonce reuse or late persistence would each hand it a second guess, so:
1. **Fresh nonces.** `N_I` and `N_R` come from the OS CSPRNG, fresh for every attempt. They are never stored or restored, never derived from the window, and never reused after a restart. A reused disclosed nonce lets a man in the middle grind its own nonce offline against a code it already knows.
2. **One owner.** A window has a generation. The first attempt to send a valid `pair_commit` (dialer) or to receive one (acceptor) takes ownership with a compare-and-set on `(window id, generation)`. Every other connection for that window then fails, and the dialer stops dialing. A dialer closes any other attempt that completed its handshake with `bye {code:"fed_pairing_failed"}`.
3. **Consume before release.** The owner durably marks the window **consumed** before the acceptor sends `pair_nonce`, and before the dialer sends `pair_reveal`. The code is computed and shown, and a confirmation accepted, only after that. Persisting "eventually" isn't enough: a crash between sending and persisting would restore an already-tested guess.
4. **No recovery.** On restart, any window that is owned or consumed is failed for good. Nothing reopens it or retries it automatically, and the operator is told to start again.

Once a window is owned, any end of its attempt other than a grant fails the window for good. Replacing, expiring or cancelling a window ends its sessions with `bye {code:"fed_pairing_expired"}` and ends its watchers.

**Confirmation.** Each operator compares the two screens and answers "They match" or "They don't match". How a computer collects its operator's answer is outside the wire; one that can't collect it ends the attempt with `fed_pairing_failed`.
- **Sending.** Each side sends `pair_confirm {match}` once its operator answers.
- **The grant.** A computer rosters the peer (class `computer`, no permission group, verified) only when its own operator said match **and** the peer's `pair_confirm` said `match: true` on this attempt.
- **The grant is pinned.** It is one durable transaction. It compares the window's pinned coordinates (window generation, target key, supersession generation, expected roster version) and rechecks that the target is still a live account device. It stores the static key and both machine ids from this session's transcript, never a fresh registry lookup. A device removed, superseded or re-enrolled after message 2, or a window cancelled, replaced or unpaired, fails the grant however late a confirm arrives, and that side sends `bye {code:"fed_pairing_failed"}`.
- **`pairing_result`.** A side sends `{"type":"pairing_result","outcome":"granted"}` only after its grant has committed. It is informational: receiving one never causes a roster write. A side closes the transport once it has sent its own `pairing_result` and received the peer's `pairing_result` or `bye`, or at the 120 s deadline. Neither side sends a `bye` after its `pairing_result`.
- **What a confirm proves.** That the peer endpoint asserted match, not that a person there acted. The local operator's "yes" is the only consent the local grant rests on.
- **Ending without a grant.** These byes have no body and no `message`:
  - `bye {code:"fed_pairing_declined"}`: this side's operator answered "They don't match". It follows that side's `pair_confirm {match:false}`. A side that receives `pair_confirm {match:false}` grants nothing.
  - `bye {code:"fed_pairing_expired"}`: the operators didn't both answer within 120 s of the claim, or the window was replaced, cancelled or expired.
  - `bye {code:"fed_pairing_failed"}` (new in r6.10): any other end. That covers a reveal that doesn't match `c`, an equal nonce, a frame refused under Strictness, lost ownership, a failed grant, and an operator answer that couldn't be collected.

  A transport that closes without one of these ends the attempt as failed.
- **Half-paired.** A crash or a lost frame after both operators answer can leave one computer holding the other while the other doesn't. That's an availability cost, not a bypass, because each side's grant still needed its own operator's yes. The fix is to unpair and pair again.

**Strictness (exception to §5's additive rule).** On a computer pairing session both directions are strict. The receiver ends the attempt, sends `bye {code:"fed_pairing_failed"}`, closes and grants nothing on any of these:
- a frame type other than the six above, including an unknown type, `hello`, `keepalive` and §3.6's `pairing_attestation`;
- a header with a missing or extra member, or a member outside its rule;
- a header over 512 bytes, or a nonzero `body_len`;
- a frame out of order, repeated, or in the wrong direction.

A session that never exchanged `hello` has no ordinary close codes, so a `bye` with `fed_goodbye`, `fed_rekey` or `fed_protocol_violation` is refused too. The four `pair_*` types are never ordinary or share traffic: on either, `pair_commit`, `pair_nonce`, `pair_reveal` and `pair_confirm` are protocol violations (§12), as `pairing_result` already is. New computer pairing vocabulary comes with a new prologue, never as an additive field.

### 3.9 Leaf bridges (r6.13, requires `leaf-bridge-v1`)

A leaf bridge is a short-lived second session between two paired computers. It carries the bytes of a NATS leaf link from one computer's ck-bus to the hub computer's NATS server when that server's leaf port cannot be reached directly. The hub's TLS runs end to end inside the bridge and ck-bus pins its public key, so callosum never sees plaintext. Like a share session (§3.7) it is never arbitrated against the ordinary session, and it carries no catalog, call, ledger state or subscription.

Two roles take part, and they are separate from the Noise roles. The **bridging computer** is the one whose ck-bus asked for the bridge. The **hub computer** is the one the account's current hub choice names (§6 `hub`); it connects the bridge to its own leaf port. Either computer may be the Noise initiator. Bridge byte counts and close causes are recorded locally, never sent.

**Discovery.**
- A computer lists `leaf-bridge-v1` in its ordinary hellos to computers only. The feature is negotiated when both hellos list it. A computer opens a bridge, or sends `bridge_request`, only to a peer whose current ordinary session negotiated it. A computer that predates it never receives a bridge hello; it would refuse one anyway, with `bye {code:"fed_limits_unsupported"}` for an unknown `session_kind`.

**Who dials.** The ordinary dial rules apply unchanged (§2.1, rdv-wire §6.5): either side may dial a direct candidate, but only the lower-key side may open a relay pipe, and the rendezvous service refuses a `relay_open` from the other side (rdv-wire §6.6). So:
- **The bridging computer dials** when a direct candidate connects, or when the relay is needed and its key is the lower one. Its hello carries `session_kind: "leaf_bridge"` and no `bridge_id`.
- **The hub computer dials on request** when the relay is needed and the hub's key is the lower one. The bridging computer sends `bridge_request {bridge_id}` on its ordinary session with the hub (`bridge_id` is 16 bytes from a cryptographically secure random generator, as 32 lowercase hex characters). The hub applies its admission rules (below); if it refuses before dialing, it answers on the ordinary session with `bridge_refused {bridge_id, code}`, `code` being `fed_bridge_unavailable` or `fed_busy`. Otherwise it opens the relay pipe as its opener, so it is the Noise initiator, and its hello carries `session_kind: "leaf_bridge"` and that `bridge_id`. A hub whose key is the higher one cannot open the relay pipe and refuses with `fed_bridge_unavailable`. A request that dial fails MAY also be answered with `bridge_refused {code:"fed_bridge_unavailable"}`.

**The bridge hello.**
- The dialer (always the Noise initiator) sends an ordinary §6 hello with `session_kind: "leaf_bridge"`, and MUST NOT include `connection_attempt_id`. The other side answers with its ordinary hello. Neither side reads or stores the identity fields of a bridge hello (`machine_id`, `key_record`, `key_record_seen`, `hub`), and its limits and features negotiate nothing beyond the bridge.
- A bridge hello from the Noise responder is a protocol violation (§12). A bridge hello with `connection_attempt_id`, a `bridge_id` on a hello that is not a bridge hello, or a `bridge_id` that is not 32 lowercase hex characters gets `bye {code:"fed_limits_unsupported"}` (§6).

**Admission.**
- **On the hub computer, for a bridge hello without `bridge_id`, and for a `bridge_request`:** the peer is a verified, currently paired computer admitted for new sessions; this computer is the hub its own stored hub choice names; and it knows its leaf port. Otherwise `bye {code:"fed_bridge_unavailable"}` (or `bridge_refused` with that code) and close. The hub holds at most `BRIDGES_PER_PEER_MAX` bridges per peer, counting a requested bridge from admission until it ends, so a reconnecting leaf can overlap the bridge it replaces; one more gets `bye {code:"fed_busy"}` (or `bridge_refused` with that code).
- **On the bridging computer, for a bridge hello with `bridge_id`:** the sender is the current peer hub, and `bridge_id` names a pending `bridge_request` this computer sent to that sender, used at most once and no later than `BRIDGE_REQUEST_TTL` after it was sent. Anything else, including a replayed or expired id, or an id sent to a different peer, gets `bye {code:"fed_bridge_unavailable"}`.

**Ready.** After both hellos, and after admission, the hub computer sends one `bridge_ready`. It then waits up to `BRIDGE_FIRST_BYTES_WAIT` for the first record that carries leaf bytes, and only then connects TCP to `127.0.0.1:<leaf_port>`, within `BRIDGE_LEAF_CONNECT`, writing those bytes first. A leaf port that refuses, or a leaf that sends nothing in time, closes the bridge. So the leaf link must speak first: ck-bus runs its leaf links TLS-first (`handshake_first` on the hub listener and the leaf remotes), so the leaf's ClientHello is the first byte, and nothing in plaintext crosses the bridge. The hub connects late because its leaf listener expects the leaf's TLS ClientHello within a short handshake timeout of the TCP connect, and the bridging computer's leaf may dial its loopback port several seconds after `bridge_ready`. Both dial paths are identical from here on, and a bridge's direction never changes.

**The switch to raw bytes.** Once either side has switched, no frame can be told apart from leaf bytes, so the switch is fenced on both sides:
- The hub computer sends nothing before `bridge_ready` except `bridge_ready` or a `bye`. `bridge_ready` is the last frame in its Noise transport record. After it, the hub sends only raw records.
- The bridging computer sends nothing before it has read `bridge_ready` except a `bye`, after which it closes; a `keepalive` from it in that window is a violation. It switches to raw only after reading the record that ends with `bridge_ready`. Bytes behind `bridge_ready` in that record are a violation.
- From the switch on, each Noise transport record's payload is opaque leaf bytes, written to the leaf connection in order as read. There are no frames at all: no `keepalive`, no `bye`. An empty record carries nothing. §9 keepalive and staleness do not apply; the leaf link's own pings keep it alive, and a dead side is found by the bridge's write-progress bound (`BRIDGE_WRITE_STALL`).
- Either side's leaf connection closing closes the Noise transport, and the transport closing or failing closes the leaf connection at once, so ck-bus sees the drop without waiting on its pings.
- Each side reads one direction only as fast as the other side writes it: it reads the next record only once the previous one is written to the leaf in full, and reads the leaf again only once the previous record is written to the transport. So a bridge buffers at most one record each way.

**The bridging computer's local side.** ck-bus calls `callosum.leaf_bridge_open {fingerprint}` (push-wire, local management). Callosum refuses unless the fingerprint is the current `peer` hub and its ordinary session negotiated `leaf-bridge-v1`. It opens the bridge first, trying direct candidates and then whichever relay path the key order allows, and answers `{port}` only after `bridge_ready`, so a failed bridge is a typed error to ck-bus, never a dead socket. It then listens on `127.0.0.1:<port>`, accepts exactly one connection within `BRIDGE_ACCEPT_WINDOW`, closes the listener, and joins that connection to the bridge. No connection within the window closes the bridge.

**Frames on a bridge, and around it.** On a bridge session, before the switch, only these are legal:
- `bridge_ready`: hub computer → bridging computer, once, the last frame of its record;
- `bye`: either direction.

Any other type, including `keepalive`, `hello` after the hellos and a type the receiver doesn't know, is a protocol violation, as is any frame after the switch (there are none: every record is leaf bytes). On an ordinary computer session that negotiated `leaf-bridge-v1`, `bridge_request` (bridging computer → hub computer) and `bridge_refused` (hub computer → bridging computer) are legal; a hub computer that receives `bridge_request` while not the hub answers `bridge_refused`, and a `bridge_refused` for an unknown or expired `bridge_id` is ignored. On an ordinary session that did not negotiate the feature, both are violations, and `bridge_ready` is a violation on every session that is not a bridge.

Headers (all three have no body):

```
{"type":"bridge_ready"}
{"type":"bridge_request","bridge_id":"4f1c2b7a9e3d5f60718293a4b5c6d7e8"}
{"type":"bridge_refused","bridge_id":"4f1c2b7a9e3d5f60718293a4b5c6d7e8","code":"fed_busy"}
```

The headers are closed: `bridge_ready` is exactly `type`; `bridge_request` is `type` and `bridge_id`; `bridge_refused` is `type`, `bridge_id` and `code`. A missing or extra member, a `bridge_id` other than 32 lowercase hex characters, or a `code` other than `fed_bridge_unavailable` or `fed_busy` is a header-schema violation (§12). Bridge vocabulary grows by a new feature.

**Lifetime and limits.** A bridge is not an established session for the two-per-key cap, is never arbitrated (§2.1), and is exempt from rotation (§3.5). It counts toward no call, ledger, catalog or subscription limit, and touches none of that state. Opening one is limited by the §3.4 per-source bucket, the per-peer preparation limit and `BRIDGES_PER_PEER_MAX`. Revocation, unpairing, tombstoning, peer removal and shutdown close every bridge to that peer. A relay pipe's own closes (its byte budget, its token re-check, its idle limit) end the bridge like any transport close, and ck-bus opens a new one. Each side records one audit row when bytes start to flow and one when the bridge closes, with the cause and the bytes carried each way.

The `leaf-bridge-v1` vectors (`test-vectors/leaf-bridge-v1/`) are normative for the bridge hello rules, the three headers, the pre-ready rules, and the `leaf_bridge_open` reply and refusal bodies.

### 3.10 Remote pairing (r6.14, `remote-pair-v1`)

The new device **D** (a phone or desktop app) pairs with a target computer **T**. A computer **C**, already paired with T, supplies the second screen and confirms on T's behalf. The person starts on D, selecting T by name, platform and short fingerprint from the signed account device list. The person then selects D and T on C. Remote pairing is neither QR pairing (§3.6) nor computer pairing (§3.8). Its two standalone Noise session purposes carry no `hello`, catalog, call, or keepalive. The `remote-pairing-v1` vectors pin the derivation bytes and closed headers and supply state cases for implementers.

**Authority to confirm.** The permission is per direction and defaults off. While pairing two computers (§3.8), each computer can ask its own operator, independently of the mandatory codes-match answer, whether the other computer may confirm new phones and desktops for it. An explicit yes grants both classes; no answer grants neither. This optional answer is carried only with the local operator's answer into the local durable grant transaction, where it is stored against that peer's new pairing generation. There is no new §3.8 frame, field, or transcript input: the published `computer-pairing-v1.*` wire stays unchanged. Neither a peer's answer nor its `pair_confirm` can grant this permission locally.

Previously paired computers have the permission off. T's operator may change it later using a confirmation prompt on T, independently for each class. T clears it on unpair or re-pair and never inherits an old answer. T's `devices_read` lists the enabled permissions and pairings each confirmer confirmed; revocation stops new confirmations but does not remove devices already paired. C learns it is not allowed for a class from `remote_pair_open`'s `fed_not_allowed` refusal. A later version could add an advisory hint for C's picker.

**Control session (C ↔ T).** Both ordinary hellos MUST negotiate `remote-pair-v1` (§6), and only ordinary computer sessions carry these frames. A computer may act as C for one ceremony and T for another; directions below refer to a single ceremony. C sends an open to, and shows a code only from, the selected T's locally verified, current `computer` pairing, on the same pinned ordinary session. Negotiating the feature and finding a `computer` class label are not enough: C checks the current verified pairing and its pinned key and generation. C sends at most one unanswered open on that session. T keeps a window bound to the opening session; neither endpoint moves it to a successor. Loss or rotation of that session cancels the window, counts as a decline on C, and ends D's attempt. Ordinary rotation, including after key records or the hub choice change, is not held for a ceremony. The person must start again.

| Direction | Header |
|---|---|
| C → T | `{"type":"remote_pair_open","device_key":"<D key>","class":"phone"}` |
| T → C | `{"type":"remote_pair_opened","window_id":"<id>","generation":"<g>"}` |
| T → C | `{"type":"remote_pair_code","window_id":"<id>","generation":"<g>","transcript_hash":"<hash>","code":"012345"}` |
| C → T | `{"type":"remote_pair_confirm","window_id":"<id>","generation":"<g>","transcript_hash":"<hash>","decision":"confirm"}` |
| C → T | `{"type":"remote_pair_cancel","window_id":"<id>","generation":"<g>"}` |
| T → C | `{"type":"remote_pair_done","window_id":"<id>","generation":"<g>","outcome":"granted"}` |
| T → C | `{"type":"remote_pair_refused","code":"<refusal>"}` (open failure) |
| T → C | `{"type":"remote_pair_refused","code":"fed_pairing_busy","retry_after_s":3600}` (open failure at the hourly cap; hint optional) |
| T → C | `{"type":"remote_pair_refused","window_id":"<id>","generation":"<g>","code":"<refusal>"}` (failure after `opened`) |

**Open and preconditions.** T checks all of the following at open and rechecks them before grant:

1. C is a verified, current `computer` peer on the same account, holding the confirm permission for this class.
2. D is a live, approved device in T's signed account registry, not removed or superseded, and D and T have different keys. At grant, D's enrollment and supersession coordinates still match those pinned at open.
3. `phone` requires an `ios` or `android` account-record platform; `app` requires a `macos`, `windows` or `linux` record without the `fed-serve` capability. These case-sensitive strings are enrollment claims, not hardware proofs. D's hello or frames cannot choose its roster class.
4. T has a configured remote-pairing profile for the class (`remote_pairing.profiles.phone` or `.app`). It is the initial assignment; hard class gates still apply.

At open, T mints a fresh 16-byte id from the operating system's cryptographically secure random number generator and assigns a generation that is not reused for the window slot. It binds the id/generation to the current C key and pairing generation, opening session, D key and enrollment/supersession coordinates, class, profile and expected roster version. T answers `opened` only after successfully opening the window. A window is usable for at most 120 s from open, not from the handshake or from display of the code. T allows one active window per (C, T) and one per D key across all C. Open, held and owned windows all count until they end. An open never replaces one in progress. In addition, T permits five successful opens per C key in a rolling hour, counted durably across restarts. An open reserves its slot before T replies; refusals do not count and a confirmed crossed-leg failure releases the slot. The optional `retry_after_s` is the wait to the next available hourly slot, rounded up to whole seconds in [1, 3600]. A well-formed confirm for a non-live or different binding (wrong id, generation or transcript, or no live matching code) is ignored, not a violation. The first matching decision wins; duplicate or conflicting later confirms change nothing. C may send `cancel` after `opened`, even before there is a code; a cancel affects only the matching live window on the opening session. The first terminal transition wins, so a late confirm cannot undo a cancellation or decline, and a late cancel cannot undo a grant. T's well-formed stale or repeated frames crossing C's messages are likewise ignored, without reviving a window or showing another prompt. These race rules do not relax header, scope or direction validation.

After `opened`, `done` with outcome `granted` or `not_granted` is the only terminal event on C↔T. On failure, send an applicable typed `refused` first, when there is one, then `done: not_granted`. A post-open `refused` without `done` is advisory; on a grant send only `done: granted`. Loss of the control session still ends the window locally without waiting for a terminal frame.

| Refusal code | Meaning |
|---|---|
| `fed_pairing_declined` | C declined, including a lost or cancelled prompt, or D did not match |
| `fed_pairing_expired` | the window expired or was cancelled |
| `fed_pairing_busy` | the per-(C, T), per-D or hourly open cap is full |
| `fed_target_unavailable` | T is asleep or unreachable from C (reported locally on C if there is no session) |
| `fed_not_paired` | C is not a current verified computer peer, or is no longer at the pairing generation pinned at open |
| `fed_not_allowed` | C lacks permission for this class |
| `fed_not_account_device` | D is not live and approved, is T itself, or the pinned account record changed |
| `fed_class_not_allowed` | the class does not match D's record, or its profile is missing or no longer matches the open binding |

**Noise and roles (D ↔ T).** Use `Noise_IK_25519_ChaChaPoly_BLAKE2s` (§3.1) with empty payloads (message 1: 96 bytes; message 2: 48 bytes). The ceremony prologue is the ASCII `ck-remote-pair/v1` followed by one mode byte, with no separator or terminator:

| Mode byte | Path | Initiator (I) | Responder (R) |
|---|---|---|---|
| `00` | direct | D | T |
| `01` | relay, D's static key is lower | D | T |
| `02` | relay, T's static key is lower | T | D |

Key order is unsigned, lexicographic over the 32 raw bytes; equal keys are refused. Only the lower key may open the relay pipe, with a standalone rendezvous `relay_open` (rdv-wire §6.6), correlated by the `of_seq` on its grant; `connect_request` plays no part. D's direct leg dials T's candidates from T's signed registry mirror. The side that receives the unsolicited grant (side b) redeems it only for an active attempt naming the opener (a live window on T, a pending start on D) and otherwise refuses with zero bytes. If T is lower, it starts its relay leg (mode `02`) only if no direct message 1 from D authenticated within 3 s of the open. D takes an inbound pairing pipe only for a pending attempt naming that T. A side holding an authenticated direct leg drops its relay leg before claiming. A rare remaining split ownership across two authenticated legs ends the attempt without a grant; that open is not charged to C's hourly quota. D does not know the window before the handshake; T sends it inside Noise. The prologue binds the carrier and roles but does not include keys: IK includes the responder static key as a pre-message and mixes the initiator static into message 1. Both keys enter the final handshake hash. A direct listener can therefore try one fresh Noise state per purpose without knowing or searching candidate keys and without a new preamble.

A relay grant carries no purpose. On T, a side-b grant from D can be for an ordinary reconnect, a mode `01` ceremony, or a mode `01` status lookup. T redeems it only when one of those purposes admits D and tries message 1 under a fresh prologue for each permitted purpose. T hands off to the purpose that authenticates and closes with zero bytes if none does. The same demultiplexing applies to direct connections: T tries the ceremony only while it has a live remote window, and status only while it has an unexpired receipt. Ordinary and §3.10 together take at most three trials per carrier inside the handshake deadline, separate from the existing direct §3.6 and §3.8 trials.

D is dial-only and publishes no candidates (rdv-wire §6.5.2). T opens a relay to D only for the mode `02` ceremony; ordinary dials still require a relay candidate. On D, a side-b grant from T is only for that ceremony. D refuses the grant unless a pending start names T. If it redeems, D waits for message 1 under the mode `02` ceremony prologue within the handshake deadline; failure closes with zero bytes. D does not try an ordinary handshake, and status is never mode `02`.

**Admission, ownership and consume.** The §3.4 half-open, per-source and handshake bounds apply. On the responder, verify all of message 1 (including the payload tag and rejection of low-order points) before checking the authenticated key and the mode. T admits only the D named by an open live window. D admits only the T named by its pending attempt. The initiator likewise verifies the other endpoint is the selected key and authenticates message 2 before using transport. The responder takes a provisional hold before message 2, at most one per local window or pending attempt; before that, failure sends zero bytes. A hold lapses on disconnect or 10 s after accept without a claim, leaving the window/generation unchanged. A replay of message 1 may obtain message 2 for a named key, but cannot send a transport-authenticated `pair_commit` or own the window.

On each side the only claim point is the commit: I compares and swaps before sending `pair_commit` on the authenticated session; R does so on receipt of a valid transport-authenticated `pair_commit`. T compares `(window_id, generation)`; D compares the generation of its own pending start and binds the authenticated window id/generation to that ownership. A loser has no authority and cannot release a nonce; crossing claims on competing legs can end the attempt without a grant. Once claimed, no other leg is attempted for that local start. R durably consumes its owned attempt before sending `pair_nonce`; I does so before sending `pair_reveal`. Both use fresh OS CSPRNG nonces, never persisted or restored. A lost connection, failure, cancellation or restart never reopens an owned or consumed attempt. No ceremony or pending local start is resumed after a restart, and D never creates a new one automatically. Consuming before disclosure prevents a crash from turning the same start into another guess.

T refunds the open only if it observed overlapping legs authenticated for the same D and window, and the attempt failed before T derived a transcript. A generic failure, socket close or `bye` alone never qualifies; T records the refund reason in the audit row.

**Ceremony frames (D ↔ T).** After Noise message 2 and before either side sends a commit, T sends exactly one `remote_pair_window` as its first frame. D sends nothing until it receives the binding. The confirmer key MUST be the window's pinned opener. Its name is the pinned display name for that key, not text supplied to the open operation. Display names are not proof of identity. T sends a short fingerprint for the name if no display-safe name is available. D checks that the class matches its own application (`phone` for the phone app, `app` for the desktop); on a mismatch D durably ends its local attempt as consumed, sends `bye {code:"fed_class_not_allowed"}` and does not proceed.

| Direction | Header |
|---|---|
| T → D | `{"type":"remote_pair_window","window_id":"<id>","generation":"<g>","class":"phone","confirmer_key":"<C key>","confirmer_name":"Example Computer"}` |
| I → R | `{"type":"pair_commit","commit":"<c>"}` |
| R → I | `{"type":"pair_nonce","nonce":"<N_R>"}` |
| I → R | `{"type":"pair_reveal","nonce":"<N_I>"}` |
| D → T | `{"type":"pairing_attestation","key_id":"<base64url>","attestation":"<base64url>"}` (optional, phone only) |
| D → T | `{"type":"remote_pair_match","match":true}` |
| T → D | `{"type":"remote_pair_result","outcome":"granted","target_key":"<T key>","machine_id":"<T machine id>"}` (`machine_id` optional) |
| T → D | `{"type":"remote_pair_result","outcome":"not_granted"}` |
| Either | `{"type":"bye","code":"fed_pairing_failed"}` |

The `pair_*` commitment exchange uses the §3.8 order but has no machine ids. R verifies the reveal against `c`; each side rejects an equal peer nonce. The `bye` code is limited to `fed_pairing_failed` (invalid exchange, lost ownership or other failure), `fed_pairing_declined` (no match or no consent), `fed_pairing_expired` (window ended), and `fed_class_not_allowed` (D rejects the announced class). A ceremony `bye` is terminal and is allowed only after the binding frame. T sends at most one result, then closes. It may send `not_granted` after the binding if it reaches a terminal refusal without granting. Neither side pins based on a close or a `bye`.

**Target machine id.** When its daemon has supplied one, T includes `machine_id` on every `granted` result, in the ceremony and on a status session. It is exactly 32 lowercase hex characters (§6); any other value is a protocol error. D binds the id, if present, to the pairing in the same durable transaction as the pin. It is a name, never an authority. D never binds or changes it from a later hello. If a later hello announces a different id, D keeps the bound id and logs a warning.

**Exact derivations.** `B` denotes unkeyed BLAKE2s-256 with no key, salt or personalization. Use raw bytes, not hex or JSON. Concatenate these fields into `x`, with no separators except the explicit name length:

1. ASCII `ck-remote-pair/v1` (the version label; no NUL);
2. 16-byte window id, then 8-byte unsigned big-endian generation;
3. C's, D's and T's 32-byte static keys, in that order;
4. one class byte (`01` phone, `02` app), then the mode byte from the role table;
5. two-byte unsigned big-endian UTF-8 byte length of `confirmer_name`, followed by exactly those UTF-8 bytes, with no Unicode normalization;
6. the 32-byte final Noise handshake hash `h`.

```
c               = B("ck-remote-pair-commit-v1"     ‖ x ‖ N_I)
transcript_hash = B("ck-remote-pair-transcript-v1" ‖ x ‖ c ‖ N_R ‖ N_I)
code_digest     = B("ck-remote-pair-code-v1"       ‖ transcript_hash)
code            = BE_u64(code_digest[0..8]) mod 1000000
```

Each nonce is 32 bytes. `I` and `R` mean the Noise roles, not D and T in a fixed order. Use the complete exchange (commit, responder nonce, initiator reveal) in wire order. Each calculation label is ASCII without a terminator. Neither attestation nor either confirmation enters the transcript. The wire code is six zero-padded ASCII decimal digits. Both screens render it as two zero-padded groups of three digits with a space, e.g. `012 345`. The commit precedes disclosure of the other nonce, so an intermediary gets one blind guess, not a chance to choose a nonce after learning both code inputs.

**Attestation and confirmations.** A phone may send `pairing_attestation` in D's slot immediately after the reveal (sending or receiving it, depending on role), before D displays its code or sends its match. T can send C the code as soon as the reveal is complete; it MUST process any proof before accepting D's match. Use §3.6's offline App Attest verification with `clientDataHash = SHA-256(SHA-256("ck-remote-pair-attest-v1" ‖ h))`, i.e. this session's handshake hash and a distinct domain. The slot permits at most one `pairing_attestation`, even if its base64 or proof verification fails. Missing proof or base64/verification failure in an otherwise well-formed attestation earns no mark and does not fail pairing. Invalid strict JSON, unknown type, missing/extra/wrongly typed members, an oversized header or a nonzero body in the slot is a violation, not a bad proof. A malformed match is likewise a violation and cannot be mistaken for bad proof. A second attestation, an attestation out of order or an attestation from an app is a violation. The release-build mark, when verified, is recorded only at grant and appears in T's `devices_read`, not in C's prompt.

C builds the confirmation prompt from the immutable selected devices and opened window, not caller-supplied prompt text. It shows the code, D's name, platform and short fingerprint, T's name, and the access category: “<T name>'s standard phone access” or “<T name>'s standard desktop app access.” For a phone, say its vault actions wait for confirmation on T; for a desktop app, say it gets no vault access. C neither lists individual operations nor receives a profile id or descriptor. Use the system confirmation prompt; typed confirmation is only for a platform without one. Cancellation, timeout or loss of the prompt is decline, not consent. On D, show the independently computed code (never an echo), the class, the name of T that the person selected, and the confirmer name bound into the window. D's protection against a fake T is the person's comparison with the genuine C screen. D's user must see the matching code on C before answering match; an assertion by T is not a substitute for that comparison.

C sends one `remote_pair_confirm` for the exact live `(window_id, generation, transcript_hash)` received in `remote_pair_code` on the opening session. The decision is `confirm` or `decline`. D sends one `remote_pair_match` after the reveal and optional proof, with a JSON boolean; a negative answer grants nothing. T can receive the two answers in either order. The affirmative frames assert each endpoint's local decision; a `granted` alone does not prove to D that a person compared the codes.

**Grant and phone vault hold.** T grants only when C and D both confirm for the same live attempt. Under the profile-writer lock, a profile entry written for the grant remains pending and cannot authorize access until the roster commit. T clears the pending marker after commit or removes the pending entry on refusal. T rechecks that it still owns the window at the claimed generation, that the window is durably marked consumed, and that the deadline has not passed. It authenticates D's handshake key against the pinned key, and repeats the open checks, including C's pairing generation, D's enrollment/supersession coordinates, the bound class/profile and expected roster version. On any mismatch, nothing grants. In one durable transaction, T writes the verified roster row under the class profile with a new pairing id, then an audit row naming C, then the granted receipt for that pairing id. When re-pairing, T deletes prior receipts for D in the same transaction before storing the new receipt. Only after commit does T send `granted`, using its authenticated T key, and post a notice on T naming the paired device and C. D pins only after its own local match for this attempt **and** `granted`, and only if `target_key` is the T key authenticated by the handshake. An early or wrong-key `granted` never pins.

A remotely paired phone gets the phone profile, with a separate per-peer hold on `PHONE_VAULT_OPERATIONS`. The catalog omits held operations, and the final dispatch fence refuses them with `fed_not_exposed`. Only a local operator confirmation on T (T's desktop app or `ck callosum`) clears the hold; C's consent and App Attest cannot clear it. `devices_read` on T marks held peers. A phone paired by QR on T does not get this hold.

**Half-paired and status.** If D recorded its match but lost the result, it remains unpinned and may keep only the attempt's id, generation, transcript hash, authenticated T key and its own match. This is a lookup receipt, never resumable ceremony state or nonces. D does not keep a receipt after a ceremony `not_granted` or `bye`; it deletes an existing receipt on a status `not_granted`. D offers **Check status** separately while holding a receipt. **Start pairing** always supersedes and deletes any old receipt before starting, regardless of status availability.

T keys each terminal receipt by `(D key, window id, generation)` and retains it for 24 h from the attempt's end. A later open cannot overwrite a granted receipt. Unpairing, tombstoning or re-pairing D deletes D's existing receipts. When a grant receipt exists, a status result can be `granted` only while D's current roster row still has the pairing id that grant created. A failed attempt with no transcript can never yield a granted receipt. A query never writes or replays a grant or changes any roster row.

The status prologue is ASCII `ck-remote-pair-status/v1` plus the same mode byte. D initiates a direct connection or opens a relay if its key is lower; mode `02` is not legal for status. If T is lower and no direct path works, status is unavailable. D stays unpinned and tells the person; recovery is a new remote pairing from C. If a row already exists on T, that ceremony is a re-pair with a new pairing id and the same class and grant rules. A later version could add a status trigger for a relay opened by T.

T fully authenticates message 1 as above. Only a D key with an unexpired receipt and no concurrent status session can get message 2. A replayed message 1 can therefore reveal that some unexpired receipt exists for D, but not its outcome. T allows at most one concurrent status session per D key; the session must receive its first request within 5 s after the handshake, or closes. The per-D 60 s rate is charged only on a well-formed, transport-authenticated status request (including a lookup miss), not on message 1 or message 2. A request inside the interval closes without a result. After the handshake, D sends one `{"type":"remote_pair_status","window_id":"<id>","generation":"<g>","transcript_hash":"<hash>"}`; T replies with one `remote_pair_result` of the same shape as in the ceremony, then closes. Only an unexpired receipt matching the authenticated D key and all three request fields can yield its saved result. A mismatch, or a saved grant whose pairing id is no longer present on D's roster row, gives `not_granted`. The status session has no binding, commitment, code, byes, or other frames, and writes no pairing state. D accepts a status `granted` only for the exact queried attempt with its own recorded match for that transcript, and when the payload key equals both the key authenticated in the status handshake and its saved T key.

**Closed encoding and violations.** All shown headers have exactly the members shown, except the explicitly optional hourly retry hint. All are §5.0 strict JSON, with `body_len` zero. Keys, hashes, commitment and nonces are exactly 64 lowercase hex characters; `window_id` is 32 lowercase hex characters; `generation` is a canonical decimal string for a positive u64 (no sign or leading zeros). `class` is `phone` or `app`; `confirmer_name` is a nonblank string of at most 80 Unicode scalar values. Display-safe names exclude the Unicode 16.0 general categories Control (`Cc`), Format (`Cf`), Line Separator (`Zl`) and Paragraph Separator (`Zp`), every `Default_Ignorable_Code_Point`, and U+2800. Do not normalize or silently rewrite a received name. The optional attestation strings are unpadded base64url, with a 32-byte decoded `key_id`. A sender uses the member order shown and no whitespace. It emits non-ASCII as literal UTF-8 and escapes only `"` and `\` in strings. A receiver accepts any valid JSON escaping, member order and JSON whitespace; hashes use the decoded UTF-8 bytes.

The D↔T streaming decoder refuses a header length over 1024 bytes before buffering the header, except at T's one optional phone attestation slot. Only `pairing_attestation` may use up to 16 KiB in that slot; match and bye still have the 1024-byte cap. Once a frame occupies the slot, the decoder restores the 1024-byte ceiling for all remaining frames. The ordinary C↔T frames use the normal §5 header limit. Wrong scope/direction, unknown type, invalid schema or nonzero body is a violation (§12); on D↔T a duplicate or out-of-order frame is also a violation. Base64 or verification failure in an otherwise valid attestation is the only proof-specific exception. In a ceremony, close and grant nothing on a violation; after binding a side may send `bye {code:"fed_pairing_failed"}` before closing. A status violation closes without granting or pinning. C↔T violations follow §12's ordinary-session close. New vocabulary requires a new feature or Noise purpose/version, not an extra member.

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

- The header is a JSON object with a required string field `"type"` (§5.0's depth cap is the nesting bound; `effect` is a nested object). Unknown **fields** in a known type are ignored (additive evolution), except in the six closed subscription headers and the three closed share headers (§5.1). Unknown **types** are ignored entirely (§11 makes "unknown type that needed an answer" unreachable), except on a share session, where any type outside §3.7's list is a violation, and on a computer pairing session, where any type outside §3.8's six ends the attempt.
- JSON over a binary sub-layer is deliberate: headers stay human-debuggable and weak-agent-parseable; bodies stay raw bytes (no base64 tax on tool payloads).
- `header_len > 65536` or `body_len > negotiated cap` from an authenticated peer is a **protocol violation** (§12): both caps are known to the sender, so an oversize declaration is never legitimate. The receiver MUST NOT buffer past either cap.
- **Type-dependent body cap (r6):** after parsing a `catalog` header and before allocating or buffering its body, the effective cap is `min(negotiated max_body_bytes, 1_048_576)` (§7.2 Class A) — a `catalog` frame declaring more is the same §12 violation, and the catalog-specific cap also bounds its incomplete-frame allocation. The smaller negotiated cap always wins; both values are known to the sender, so an over-cap catalog declaration is never legitimate.
- **Share caps (r6.8):** the same rule applies to the two share types that carry a body, with their own constants (§10): after parsing a `share_call` header the effective cap is `min(max_body_bytes, SHARE_FRAMED_BODY_MAX)` for a negotiated v2 framed call and `min(max_body_bytes, SHARE_CALL_BODY_MAX)` otherwise, and after parsing a `share_result` header it is `min(negotiated max_body_bytes, SHARE_RESULT_BODY_MAX)`. A larger declaration is a §12 violation, refused before any body byte is buffered.
- Body content depends on type: JSON for `catalog`, opaque relay bytes for `call`/`call_frame` (a framed `call` body has the §8.1 layout, which only §8.3 parses), `effect_status_list_result`, `subscribe` and `notice`, a JSON error body on `end` only when its `reason` is `module_error` (§5.1 note ²), the management call or §8.1 framed management body for `share_call`, the recorded answer or a JSON error body for `share_result` (§5.1 note ³), empty otherwise (including `effect_status_list`, `open`, `subscription_refused`, `unsubscribe`, `share_ready` and the three bridge types; a nonzero `body_len` on a bodyless type is a protocol violation).

### 5.0 Strict JSON (normative for all fed-parsed JSON)

Everywhere the fed layer parses JSON — fed-frame headers, `catalog` bodies, the §8.3 call-body parse — the parser MUST enforce: UTF-8; top level is an object; **duplicate member names at any object level are rejected**; numbers are finite; nesting depth ≤ 128. A document failing any of these is a protocol violation for headers/catalogs, `fed_bad_call` for call bodies. This kills the JSON-parser-divergence class (duplicate-key smuggling, NaN, deep-nesting stack abuse) at the door rather than per-feature. It applies only to what the fed layer itself parses — relayed opaque bytes (call results, module errors) are untouched.

Protocol-defined integer fields in fed headers/bodies MUST be non-negative integers < 2^53 (safe-integer range compatible with JavaScript number parsing). Out-of-range or wrong-typed values in a known field are a protocol violation, not a value to clamp; `generation` and, for a receiver that understands it, `payload.max_bytes` retain their specified bounds. This rule does NOT apply to module-authored verbatim catalog content: `modules[].tools[].schema` and `modules[].management.config_schema` are opaque JSON. A receiver accepts any valid JSON number there without validating its sign, integer range, or schema semantics. Members a reader does not know are ignored without field validation, including numeric validation. The document-level strict-JSON rules above still apply.

**Header schemas are binding:** for each type in §5.1, the fields named in this spec are required with exactly the stated types (`effect.incarnation` = UUID-format string, `effect.seq` = safe integer, `k` ∈ the enumerated set, `deadline_ms` = safe integer, etc.). A known-type header missing a required field or failing a type/range check is a protocol violation (§12) — never a guess, never a default.

### 5.1 Type registry (v1)

| type | direction | body | purpose |
|---|---|---|---|
| `hello` | both, first message | none | version/feature/limit negotiation (§6) |
| `bye` | both | none | graceful close / typed close reason |
| `keepalive` | both | none | liveness (§9); may carry `confirmed_watermark` and `confirmed_effects` (§8.8) |
| `catalog` | both | JSON | exposed-catalog snapshot (§7) |
| `call` | origin → serving | opaque | tool-call forward (§8); may carry `confirmed_watermark` and `confirmed_effects` (§8.8), and `framed` (§8.1; requires `framed-calls-v1`) |
| `call_frame` | serving → origin | opaque | response/error/progress relay (§8) |
| `call_cancel` | origin → serving | none | best-effort cancel (§8.6) |
| `effect_status` | origin → serving | none | ledger query for one effect (§8.8; requires `effects-v1`) |
| `effect_status_result` | serving → origin | opaque¹ | recorded outcome / not-found / expired / confirmed (§8.8; requires `effects-v1`; `confirmed` requires `effects-v2`) |
| `effect_status_list` | origin → serving | none | ledger query for 1–32 effects (§8.8; requires `effects-v2`) |
| `effect_status_list_result` | serving → origin | opaque¹ | ordered ledger answers (§8.8; requires `effects-v2`) |
| `pairing_result` | computer → phone on QR pairing sessions; both ways on computer pairing sessions | none | the grant that ends a QR pairing (§3.6), or that one side's computer pairing grant has committed (§3.8); a protocol violation on any other session |
| `pair_commit` | Noise initiator → responder, computer or remote ceremony only | none | the initiator's commitment `c` (§3.8, §3.10) |
| `pair_nonce` | Noise responder → initiator, computer or remote ceremony only | none | the responder's nonce `N_R`; machine id only in §3.8 |
| `pair_reveal` | Noise initiator → responder, computer or remote ceremony only | none | the initiator's nonce `N_I`, checked against `c`; machine id only in §3.8 |
| `pair_confirm` | both, computer pairing sessions only | none | the sender's operator's answer, `match` true or false (§3.8, r6.10) |
| `pairing_attestation` | phone → computer, QR pairing or phone remote ceremony only | none | optional iOS App Attest: after message 2 (§3.6) or after reveal (§3.10) |
| `session_assertion` | phone → computer, first frame after `hello` | none | optional iOS App Attest assertion that marks this session's routes `build_class: production` (§3.6.1) |
| `subscribe` | origin → serving | opaque | open a subscription to a watch operation (§8.9; requires `subscribe-v1`) |
| `open` | serving → origin | none | the subscription was admitted and delivered to the module; notices may follow, and a module refusal arrives as `end {module_error}` (§8.9; requires `subscribe-v1`) |
| `subscription_refused` | serving → origin | none | the subscription did not open; carries one `code` (§8.9; requires `subscribe-v1`) |
| `notice` | serving → origin | opaque | one module notice, verbatim (§8.9; requires `subscribe-v1`) |
| `end` | serving → origin | none or JSON² | the subscription's single terminal; carries one `reason` (§8.9; requires `subscribe-v1`) |
| `unsubscribe` | origin → serving | none | cancel a subscription (§8.9; requires `subscribe-v1`) |
| `share_ready` | computer → phone, share sessions only | none | the share slot is taken and calls may follow (§3.7; requires `share-v1`) |
| `share_call` | phone → computer, share sessions only | JSON within `SHARE_CALL_BODY_MAX`, or §8.1 framed bytes within `SHARE_FRAMED_BODY_MAX` on v2 | one share management call (§3.7, §8.10; framing requires `share-v2`) |
| `share_result` | computer → phone, share sessions only | none or JSON³, at most `SHARE_RESULT_BODY_MAX` | the single answer to one `share_call` (§3.7, §8.10; requires `share-v1`) |
| `bridge_ready` | hub computer → bridging computer, leaf bridges only, once | none | the leaf port is connected; the last frame of its Noise record, after which every record carries raw leaf bytes (§3.9, r6.13) |
| `bridge_request` | bridging computer → hub computer, ordinary computer sessions only | none | asks the hub to dial a leaf bridge carrying `bridge_id` (§3.9; requires `leaf-bridge-v1`) |
| `bridge_refused` | hub computer → bridging computer, ordinary computer sessions only | none | the hub refused a `bridge_request` before dialing; carries `bridge_id` and `code` (§3.9; requires `leaf-bridge-v1`) |
| `remote_pair_open` | C → T, ordinary computer session | none | ask to open a window for D and its class (§3.10; requires `remote-pair-v1`) |
| `remote_pair_opened` | T → C, ordinary computer session | none | the allocated window id and generation (§3.10; requires `remote-pair-v1`) |
| `remote_pair_code` | T → C, ordinary computer session | none | the code and transcript hash for the open window (§3.10; requires `remote-pair-v1`) |
| `remote_pair_confirm` | C → T, ordinary computer session | none | C's decision on that transcript (§3.10; requires `remote-pair-v1`) |
| `remote_pair_cancel` | C → T, ordinary computer session | none | cancel the named live window (§3.10; requires `remote-pair-v1`) |
| `remote_pair_done` | T → C, ordinary computer session | none | terminal outcome after opened (§3.10; requires `remote-pair-v1`) |
| `remote_pair_refused` | T → C, ordinary computer session | none | typed open or window failure (§3.10; requires `remote-pair-v1`) |
| `remote_pair_window` | T → D, remote ceremony only | none | the authenticated window binding before the commitment (§3.10) |
| `remote_pair_match` | D → T, remote ceremony only | none | D's codes-match answer (§3.10) |
| `remote_pair_status` | D → T, remote status only | none | request the saved result for one attempt (§3.10) |
| `remote_pair_result` | T → D, remote ceremony or status only | none | granted with T's key, or not granted (§3.10) |

¹ `effect_status_result` carries a body only when `status:"recorded"` and `body_omitted` is false (the recorded terminal's body, verbatim); otherwise `body_len` MUST be 0. `effect_status_list_result` carries the concatenation of included recorded bodies in item order. Its frame `body_len` MUST equal Σ included item `body_len` EXACTLY (0 when nothing is included); any mismatch is a §12 protocol violation.

² `end` carries a body only when `reason` is `module_error`, and then the body MUST be a §5.0 strict-JSON object with a non-empty string `code`, an optional string `message` and an optional `detail` of any JSON type (the module's error body, rewrapped per §8.9). A non-empty body on an `end` whose `reason` is one of the other eight known reasons (`completed`, `unsubscribed`, `lagged`, `module_restarted`, `not_exposed`, `revoked`, `rotating`, `draining`) is a §12 protocol violation. An `end` with a reason the receiver doesn't know keeps whatever body it carries, unparsed, so a later reason can define one.

³ `share_result` carries no body when `k` is `in_progress`. With `k:"response"` the body is the module's recorded response, verbatim. With `k:"error"` it MUST be a §5.0 strict-JSON object with a non-empty string `code` and, if present, a string `message` (the §8.5 error body); anything else is a §12 protocol violation.

**Share headers are closed (r6.8).** The three share types have exact header member sets, like the subscription headers below and for the same reason: `share_ready` is exactly `type`; `share_call` is `type`, `share_id`, `module`, plus optional `framed: true` only on a v2 session; `share_result` is `type`, `share_id`, `k`, plus `never_ran` only as `true` on a `k:"error"`. The member rules are in §3.7. All three are protocol violations on any session that is not a share session, whatever was negotiated, as `pairing_result` is outside a pairing session.

**Bridge headers are closed (r6.13).** `bridge_ready` is exactly `type`; `bridge_request` is `type` and `bridge_id`; `bridge_refused` is `type`, `bridge_id` and `code`, where `code` is `fed_bridge_unavailable` or `fed_busy`. `bridge_ready` is a protocol violation on any session that is not a leaf bridge; `bridge_request` and `bridge_refused` are violations anywhere but an ordinary session that negotiated `leaf-bridge-v1`. The member rules are in §3.9.

**Remote pairing headers are closed (r6.14).** Every §3.10 header is bound to its specified scope, direction and members, including `bye` and the pairing headers that have a separate §3.8 form. On a remote ceremony or status session any other vocabulary is a violation.

**Subscription headers are closed (r6.7).** The six subscription types have exact header member sets, and a header with a member missing or any extra member is a header-schema violation (§12). This is a deliberate exception to §5's unknown-field rule: subscription vocabulary grows by a new feature, never by an additive field.

| type | header members |
|---|---|
| `subscribe` | `type`, `id`, `module`, `op` |
| `open` | `type`, `id` |
| `subscription_refused` | `type`, `id`, `code` |
| `notice` | `type`, `id` |
| `end` | `type`, `id`, `reason` |
| `unsubscribe` | `type`, `id` |

- `id` is a JSON integer in 0…2^53−1 inclusive, the same rule as `seq` and `query_id`; booleans, floats and numeric strings are not integers. There is no binary id field.
- `module` follows the §7.1 module-id rules (1–128 printable ASCII bytes, no `:`, no `.`, no whitespace); `op` follows the operation-name rules (the same, but `.` allowed).
- `code` and `reason` are non-empty strings from OPEN sets. A receiver keeps an unknown value as a string; it is never a violation. The known values are listed in §8.9.
- The fed-wire subscription vectors (subconscious `vectors/fed-subscriptions-v1/`, tag `fed-subscriptions-v1`, vendored in callosum as `test-vectors/fed-subscriptions-v1/`) are normative for the bytes of all six types.

Reserved type names (MUST NOT be reused for anything else): `ledger.*`, `relay.*` (phase 4), `leaf.*` (phase 5).

## 6. hello — negotiation

The **first fed-frame in each direction MUST be `hello`**; any other type first is a protocol violation. Both sides send hello immediately on handshake completion (no request/response ordering; the exchange is symmetric).

```jsonc
{
  "type": "hello",
  "versions": [1],                 // inner protocol versions supported
  "features": [],                  // capability strings; v1 baseline = []
  "max_body_bytes": 16777216,      // largest fed-frame body this side will accept
  "max_in_flight": 64,             // peer-wide serving execution permits (§8.7, incl. ledgered post-advisory dispatch)
  "max_subscriptions": 16,         // r6.7, only with subscribe-v1: live subscriptions this side serves for the peer (§8.9)
  "keepalive_interval_ms": 15000,  // this side's own send cadence when idle
  "incarnation": "6f0a…-uuid",     // origin incarnation (§8.2)
  "ledger_epoch": "9b1d…-uuid",     // REQUIRED: this side's serving-ledger epoch (§8.8)
  "device_name": "alex-laptop",    // display only, never trusted for anything
  "connection_attempt_id": "0123456789abcdef0123456789abcdef", // optional, r5
  "machine_id": "853ecdb6e1681c3dc8c1c578d14c23a2",            // optional, r6.5
  "key_record": {"keys": {"msgsig_ed25519": {"pub": "…", "version": "3"}}}, // optional, r6.6
  "key_record_seen": {"msgsig_ed25519": "2"},                            // optional, r6.6
  "session_kind": "share",         // optional, r6.8, initiator only; never with connection_attempt_id (§3.7); or "leaf_bridge" (r6.13, §3.9)
  "bridge_id": "4f1c2b7a9e3d5f60718293a4b5c6d7e8" // optional, r6.13, leaf_bridge hellos only (§3.9)
}
```

- **Version:** effective inner version = highest common entry of both `versions`. No common version → `bye {code:"fed_version_unsupported"}` + close (post-auth, so a typed error is safe — no oracle concern).
- **Features:** capability-gated evolution, like subc's `control_ops`. A sender MUST NOT emit a non-v1-baseline type or field unless the peer advertised the governing feature. Unknown feature strings are ignored. The following features are defined:
  - **`on-behalf-v1`** — `call` headers may carry `on_behalf_of` (§8.11). Negotiated only when both hellos list it and `mgmt-v1`. A daemon-backed receiver lists it only when its daemon advertises `scope-federated/v1`.
  - **`call-origin-v1`** — `call` headers may carry `origin`, and run and flow claims may carry additional identity members (§8.12). Negotiated only when both hellos list `call-origin-v1`, `on-behalf-v1` and `mgmt-v1`. Callosum offers it only to paired computers, and only when it offers `on-behalf-v1` and its daemon advertises `scope-federated/v2`.
  - **`deferred-v1`** — `call` headers may carry `deferred`, and tool and management catalog entries may carry `deferrable` (§7.1). Negotiated only when BOTH hellos list `deferred-v1`, `mgmt-v1`, `effects-v1` and `on-behalf-v1`. A daemon-backed receiver offers it only when it offers `on-behalf-v1` and its connected daemon is at least 0.44.5, which supports required federated stamps. A `deferred` member of any JSON type on a session without negotiated `deferred-v1` is a §12 protocol violation. Header decoding preserves any JSON value, including `null`; on a negotiated session, validation of a new call requires exactly `true` and an `on_behalf_of` claim, otherwise `fed_bad_call`. Replay lookup precedes that new-call validation (§8.11).
  - **`mgmt-v1`** — the peer understands ManagementSurface catalog entries (§7.1) and `surface:"management"` calls (§8.1). A sender never includes `management` entries in snapshots toward, or emits management calls toward, a peer without it.
  - **`effects-v1`** — the peer implements the §8.8 effect ledger: the `mutating` call marker, `effect_status`/`effect_status_result`, and the `confirmed_watermark` field. A MUTATING call toward a peer without `effects-v1` is refused at the origin with `fed_effects_unsupported` — never sent unprotected. Pure calls interop with phase-1 peers unchanged.
  - **`effects-v2`** — the peer understands §8.8 list queries and confirmed ranges. `effect_status_list`, `effect_status_list_result`, `confirmed_effects`, the `confirmed` status and `body_deferred` are legal only when BOTH hellos listed `effects-v1` and `effects-v2`; receiving one from a peer whose hello lacked either is a §12 protocol violation. Readers ship first: an origin sends these types and fields only when the other side advertises `effects-v2` (and both hellos listed `effects-v1`).
  - **`subscribe-v1`** (r6.7) — the peer implements §8.9 subscriptions. It is negotiated only when BOTH hellos list `subscribe-v1` AND `mgmt-v1` (subscriptions are to management operations), the same both-sides rule as `effects-v2` above. On a session where it is not negotiated, none of the six subscription types (§5.1) is legal — receiving any of them is a §12 protocol violation — and the serving side shows that peer no watch operation in its catalog (§7.1).
  - **`share-v2`** — share framing and the v2 session budgets (§3.7, §8.10). A computer lists it together with `share-v1` only after the boot sweep and local-catalog gates pass. A phone lists it to request v2. Both hellos on that share session must list it. It does not require `framed-calls-v1` on the share session.
  - **`share-v1`** (r6.8) — this side serves share sessions (§3.7, §8.10). Only a serving side (a computer) lists it, and it lists it in **every** hello it sends while it can serve them, on ordinary sessions too, because a phone learns it from whatever session it has. It is not negotiated per session: it is an advertisement the phone records. A share session is opened only toward a side whose hello listed it; the three share types are legal only on a share session (§3.7) and are §12 violations on any other.
  - **`leaf-bridge-v1`** (r6.13) — this side opens and serves leaf bridges (§3.9). A computer lists it only in hellos to peers whose roster class is `computer`. It is negotiated when both hellos list it; `bridge_request` and `bridge_refused` are legal only on an ordinary session where it is negotiated, and a computer opens a bridge only to a peer whose current ordinary session negotiated it.
  - **`remote-pair-v1`** (r6.14) — this computer understands the §3.10 C↔T control frames. List it only in ordinary hellos to peers whose roster class is `computer`. Both hellos must list it before either side sends any remote-pairing control frame. It does not itself give permission to confirm.
  - **`framed-calls-v1`** (r6.9) — the peer understands framed management calls: a `call` with `framed: true` whose body is the §8.1 length-prefixed JSON head followed by raw payload bytes (§8.3), and the catalog's operation `payload` declarations (§7.1). It is negotiated only when BOTH hellos list `framed-calls-v1` AND `mgmt-v1` (only management operations accept payloads), the same both-sides rule as `subscribe-v1`. An origin (a phone) sends a framed call only on a session where it is negotiated; receiving one on any other session is a §12 protocol violation, closed before anything is admitted or dispatched. On a session without it the serving side shows no `payload` declarations, so the catalog bytes are exactly those of a module that declares none. Callosum lists it in every hello as a serving side; it never originates framed calls.
- **Limits:** effective `max_body_bytes` for each direction = the **receiver's advertised value** (sender enforces the peer's cap on send; receiver enforces its own on receive — the two views agree by construction). Same rule for `max_in_flight`. Defaults: 16 MiB, 64. Both are profile knobs per peer (§13); a sender with a payload over the peer's cap fails the call locally with `fed_body_too_large` — it MUST NOT transmit it.
- **Valid ranges (hello is rejected outside them):** `max_body_bytes` ∈ [4096, 2^32−1]; `max_in_flight` ∈ [1, 4096]; `max_subscriptions`, when present, an integer ∈ [1, 64]; `keepalive_interval_ms` ∈ [1000, 60000]; `versions` non-empty, ≤ 16 entries; `features` ≤ 64 entries; `incarnation` a UUID-format string; `ledger_epoch` a non-empty string; `device_name` ≤ 256 bytes. A hello outside these bounds gets `bye {code:"fed_limits_unsupported"}` + close — a peer advertising a 10^15 ms keepalive is asking to be unreapable, and the answer is no.
- **`session_kind` (r6.8):** optional. Absent means an ordinary session, exactly as before r6.8. The defined values are the string `"share"`, which opens a §3.7 share session, and, from r6.13, the string `"leaf_bridge"`, which opens a §3.9 leaf bridge and follows the same rules as `"share"` below. Any other value (another string, a different case, `"ordinary"`, an empty string, a non-string or `null`) gets `bye {code:"fed_limits_unsupported"}` + close, and the session is never arbitrated. A hello with `session_kind: "share"` MUST NOT carry `connection_attempt_id`; one that does gets `bye {code:"fed_limits_unsupported"}` + close. Only the Noise initiator may send `session_kind: "share"`; from the responder it is a protocol violation (`fed_protocol_violation`). The kind is read from the hello, before any of its other fields are stored or acted on.
- **`bridge_id` (r6.13):** optional, legal only on a hello with `session_kind: "leaf_bridge"`: the hub computer's bridge hello carries the `bridge_id` of the `bridge_request` it answers (§3.9). Exactly 32 lowercase hex characters. On any other hello, or with any other value, it gets `bye {code:"fed_limits_unsupported"}` + close.
- **`connection_attempt_id` (r5):** optional 16 raw bytes encoded as 32 lowercase hex chars, minted once per dial attempt. When both competing live sessions carry it, duplicate-session arbitration prefers the lexicographically lower attempt id after the §3.5 rekey rule and before the legacy lower-initiator tie-break.
- **`max_subscriptions` (r6.7):** the most live subscriptions this side will serve for the peer, across all of the peer's concurrent sessions (§8.9). It comes from the per-peer profile knob (§13, default 16). A side that lists `subscribe-v1` and serves subscriptions MUST send it; callosum sends it in every hello that lists `subscribe-v1`. An origin-only side (a phone) omits it, and 16 is NOT an implicit value for a peer that omits it. An origin that negotiated `subscribe-v1` and receives a serving hello without `max_subscriptions` answers `bye {code:"fed_limits_unsupported"}` + close. A present value that is not a JSON integer in [1, 64] (zero, 65, a float, a string, a boolean, `null`) gets `bye {code:"fed_limits_unsupported"}` + close, even on a hello that doesn't list `subscribe-v1`: like every known field, it is range-checked whether or not its feature is negotiated. It is the announcing side's own serving cap: a serving side never takes a limit from the origin's value. Callosum validates the peer's value at hello and uses it to cap locally originated subscriptions. An accepted peer that omits it has no serving capacity for local re-exports (§8.9).
- **Unknown hello fields are ignored (r6.5).** A receiver MUST ignore a hello field it does not know, including a nested object, and MUST still process the fields it does know. Both hellos are sent at once, so no hello field can wait for the peer's `features`. The feature rule above therefore governs every frame AFTER the hello exchange, and the hello's field set is the one place an optional field is added without a feature: `connection_attempt_id` in r5, the three fields below in r6.5, `session_kind` in r6.8, and `bridge_id` in r6.13. A field added this way MUST be optional, and its absence MUST mean exactly what a peer that predates it means. An ignored field is never echoed, stored or forwarded. Ignoring unknown fields does not relax the bounds on known ones: a known field out of its bounds is still refused with `fed_limits_unsupported`.
- **`machine_id` (r6.5):** optional. The sender's machine id, exactly 32 lowercase hex characters, as the daemon supervising it minted it; any other value is a protocol violation (`fed_limits_unsupported`). It is a NAME, never an authority: no admission, trust or skipped check may depend on it. A receiver compares it with the id bound to the peer's roster row at pairing and never binds it from a session. A peer that mints no id (a phone) omits it.
- **`key_record` (r6.6):** optional. Callosum sends this field and `key_record_seen` only to peers whose current roster class is `computer`; phones, simulators, apps and peers with no class get neither. Callosum's readers now accept 8 kinds, but senders MUST NOT send more than 4 kinds to a computer whose callosum predates this increase. Callosum announces `msgsig_ed25519`, `vault_transfer_x25519`, `fleet_epoch_wrap_x25519`, `fleet_record_ed25519` and `bus_seal_x25519`. The bus seal public key comes from the vault's `kem:bus-seal:1`, with its vault generation as `version`; an absent key is omitted. The sender's operational public keys, each VERSIONED SEPARATELY: `keys` is a map from kind to `{pub, version}`, where `pub` is lowercase hex and `version` is that key's own version in the sender's vault. There is no record-wide generation: the vault versions each key on its own, so a single version for the entire record would be invented. Bounds: 1 to 8 kinds (a peer with no keys omits the field rather than sending an empty map); each kind 1 to 32 bytes of `[a-z0-9_]` (a repeated kind is a duplicate JSON key, refused as a malformed header under §5.0 before the bounds are read); each `pub` 1 to 256 hex characters and of even length; each `version` a canonical decimal: `0`, or digits with no leading zero, at most 2^63−1, as a string so Swift and TypeScript receivers compare it without floating-point rounding. An entry with any other field, or missing one, is out of bounds. A record over any bound is a protocol violation (`fed_limits_unsupported`) and is never partially accepted. The `key_record` object holds exactly `keys`: a record-level field added later belongs in a new hello field, which older receivers ignore, not inside this one. A receiver stores at most 8 kinds per peer across sessions, because an absent kind never clears; a new kind past that is not stored and is logged. The receiver applies each kind independently: a higher version replaces the stored key; an equal version with the same key changes nothing; an equal version with a different key drops that kind (the sender's counter went backwards) and is logged; a lower version keeps the stored key. **A kind absent from a hello changes nothing**, so a sender whose vault is unavailable, and which therefore announces no keys, never clears what its peers hold. The consequence is deliberate: a kind cannot be retracted by omission, only replaced by a higher version or cleared by re-pairing. The kinds in use are `seal_x25519`, `msgsig_ed25519`, `vault_transfer_x25519`, `fleet_epoch_wrap_x25519` and `fleet_record_ed25519`; a new algorithm gets a new kind beside the old one rather than new bytes under an existing name. Trust: a record received inside a session with a peer the receiver holds as verified inherits that pairing's trust, because the session's Noise IK keys are what the pairing code authenticated. A record received from any other peer is not stored.
- **`key_record_seen` (r6.6):** optional. For each kind, the version the sender currently holds of the RECEIVER's key: a map from kind to version, with the same bounds as `key_record`'s kinds and versions. A kind absent from the map means "not held", never "version zero". It lets a machine restored from an old backup learn that a peer holds a newer version of a key than its vault can produce, and stop announcing that kind to that peer.
- **`hub` (r6.12):** optional, sent only to peers whose current roster class is
  `computer`, and accepted only from verified, currently paired computer peers on
  ordinary sessions. Its closed shape is
  `{"choice":{"kind":"computer","fingerprint":"<32 lowercase hex>","generation":"3","set_by":"<32 lowercase hex>"},"pin":{"spki_sha256":"<64 lowercase hex>","leaf_port":7422}}`.
  `pin` is optional; its two members are required when present, and `leaf_port`
  is an integer in 1..=65535. The choice has exactly the four shown members for
  `computer`, or exactly `kind`, `generation`, `set_by` for `none` and `hosted`.
  `generation` has the same canonical decimal-string bound as key versions
  (0..=2^63-1). Unknown kinds, extra or missing members, nulls and malformed
  known fields receive `fed_limits_unsupported`, not partial acceptance.
  `hosted` is reserved: a valid hosted choice is ignored and cannot be set
  locally. A computer accepts hub updates from a paired computer once the two
  have agreed on a hub. Pairings that predate this rule already count as agreed.
  For a new pairing, a receiver with no recorded choice can adopt a named hub
  and count the pair as agreed. A receiver with a recorded choice waits until
  both name the same hub. An absent choice or `none` from the new peer does not
  establish agreement; an explicit local clear is not the same as having no
  recorded choice. When two named hubs differ, neither choice nor pin is taken
  from the new peer. This holds only the hub information; the session, calls,
  watches and sharing still work.

  Once agreed, highest generation wins; on a tie, the lower `set_by`
  fingerprint wins. Equal generation and setter do not replace a choice.
  A changed choice clears the previous pin. A pin is accepted only from the
  session of the computer named by the winning choice; forwarded pins, including
  a pin for a different hub, are ignored. An omitted pin withdraws a stored pin
  only when received from that hub computer's own session, with a choice naming
  the same hub; a forwarded omission retains it. A changed choice or pin rotates computer
  sessions, as a changed key record does. The hold needs no new hello field;
  older implementations that accept `hub` but predate the hold apply the
  generation and setter rules without waiting for agreement. A peer that
  predates `hub` ignores it under the
  unknown-hello-field rule.
- **r6.6 replaces r6.5's `key_record` and `key_record_seen` shapes.** No implementation ever emitted the r6.5 shapes (the key source did not exist yet), so there is no transition: a receiver accepts only the r6.6 shapes.
- The device class is set by pairing and read from the live roster, never from `hello`. An `app` is a calling-only peer. It does not receive or announce `hub`, `key_record` or `key_record_seen`, and cannot use the phone-only session assertion (§3.6.1) to mark its routes as a production build.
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
      ],
      "management": {                  // r4, requires mgmt-v1; optional
        "operations": [
          { "name": "usage.get", "kind": "query" },  // kind ∈ { query | mutate } (shipped subc vocabulary)
          { "name": "usage.watch", "kind": "query", "delivery": "watch" },  // r6.7, only toward subscribe-v1 peers
          { "name": "upload.chunk", "kind": "mutate", "payload": { "max_bytes": 1048576 } }  // r6.9, only toward framed-calls-v1 peers
        ],
        "config_schema": { /* JSON schema, verbatim */ }
      }
    }
  ]
}
```

**Conditional role shape (r4).** `tools` + `concurrency` are required iff the module carries a ToolProvider surface; `management` stands alone for management-only modules. A module MUST carry at least one surface (`tools` non-empty or `management.operations` non-empty after filtering) or it drops entirely. Drop granularity for management mirrors tools: unknown operation `kind` → drop the OPERATION; non-string/invalid operation `name` → drop the operation; all operations dropped → drop the `management` surface (the module survives if tools remain). **Duplicate operation names within one management surface drop the whole module**, not the snapshot, even when an occurrence would otherwise be filtered for an unknown `kind` or `delivery`. Operation names follow the tool-name identifier rules with one extension: `.` is permitted (subc management vocabulary is dotted — `usage.get`). `management` entries MUST NOT be sent to a peer that did not advertise `mgmt-v1` (receivers that never learned the field ignore it anyway — unknown-field rule — but omission keeps snapshots minimal and honest).

**Management schema.** Senders include `management.config_schema` only for peers whose locally recorded roster device class is `computer`, because only those peers re-export it into a local manifest; phone, sim, app, and unknown-class peers receive operations without the unused module-authored schema. This sender-side omission is unchanged; receivers treat a present schema as opaque JSON under §5.0, not as protocol-defined numeric fields.

**Operation `delivery` (r6.7).** A management operation MAY carry `"delivery": "watch"`, which marks it as a **watch operation**: one that is opened with `subscribe` (§8.9), never called with `call`. When `delivery` is absent the operation is unary, exactly as before r6.7, so unary operations' snapshot bytes are unchanged. Rules:
- **Sender.** The serving side reads each local module's delivery marker from its subc manifest (`operation_delivery`, an open map from operation name to a delivery string). An operation is a watch only when its marker is exactly `"watch"` AND it is a `kind:"query"` operation on the module's management surface; that is the only case in which the snapshot carries `delivery`, and its only value is `"watch"`. An operation whose local marker is any other value is shown as an ordinary unary operation without `delivery`. Watch operations go only to a peer with negotiated `subscribe-v1` (§6); a peer without it sees no watch operations at all, because it couldn't use them. Watch operations on a module whose management concurrency is `serial` (including omitted concurrency, which defaults to `serial`) are omitted even when `subscribe-v1` is negotiated. Exposure applies to watch operations exactly as to unary ones (operation axis, never-federate list).
- **Receiver.** On a session that negotiated `subscribe-v1` and whose peer announced a nonzero `max_subscriptions`, callosum retains query operations with `delivery:"watch"` and re-exports them on `fed:*` with the local module protocol's `operation_delivery` watch declaration (§8.9). Without the feature or the serving cap it drops them. An unknown delivery string, any other delivery value, or a watch-marked mutation is always dropped, as is an operation with an unknown `kind`.
- **Calls.** A unary `call` naming a watch operation is refused `fed_not_exposed` with nothing dispatched, whether or not `subscribe-v1` was negotiated, so a watch is never forwarded as a call that would hang until its deadline. The serving side judges this against its current local catalog. While it holds none (during its startup), unary management calls are admitted exactly as before r6.7, and a watch reached that way is bounded by the call's own `deadline_ms`.

**Operation `payload` (r6.9).** A management operation MAY carry `"payload": { "max_bytes": N }`, which says it accepts framed calls (§8.1) whose raw payload is at most `N` bytes. When `payload` is absent the operation takes JSON calls only, exactly as before r6.9, so its snapshot bytes are unchanged. Rules:
- **Sender.** The serving side reads each local module's declarations from its subc catalog entry (`operation_payload`, a map from management operation name to `{ "max_bytes": N }` that the daemon copies from the module's manifest), and joins them to the operations by name exactly as `operation_delivery` is joined into `delivery`. A declaration is shown only when it names a management operation the module declares, that operation is not a watch (§7.1 `delivery`), and `N` is an integer from 1 to 8 388 608 (8 MiB, §10); any other declaration is treated as absent. The daemon already refuses such a manifest at HELLO, so this is defense in depth. `payload` goes only to a peer with negotiated `framed-calls-v1` (§6); a peer without it sees the operation without `payload`. Exposure applies to the operation as usual; `payload` never makes an unexposed operation visible.
- **Receiver (callosum v1).** Callosum doesn't originate framed calls. It ignores a received `payload` member (unknown-field rule), and its re-exported operations take JSON calls only.
- **Calls.** An operation with a declaration still accepts an ordinary unframed JSON call, exactly as before r6.9. The serving side judges a framed call against its current local catalog, never against what the peer's snapshot said (§8.3).

**Operation `confirm` (r6.9).** A management operation MAY carry `"confirm": true`, which says the serving module guards it with the daemon's operator confirmation, so the origin can ask its own user before sending it. When absent, the operation is shown exactly as before. Rules:
- **Sender.** The serving side reads `confirm_operations`, a list of management operation names the daemon copies from the module's manifest, from each module's subc catalog entry and marks those operations `"confirm": true`. A name that isn't a management operation the module declares is ignored. It is offered on every session, since receivers that predate it ignore an unknown operation member. Exposure applies as usual, and the mark never makes an unexposed operation visible.
- **Receiver.** A value other than the JSON boolean `true` drops that operation, as a bad `delivery` does. Callosum doesn't originate confirmed calls and ignores the member. The mark is advice to the origin's user interface: the module's own `operator.confirm` remains the check.

**Operation `deferrable` (`deferred-v1`).** A tool or management operation MAY carry `"deferrable": true`, advertising that it supports deferred calls. When absent the operation is not deferrable. Rules:
- **Sender.** The mark is emitted only on a session with negotiated `deferred-v1`, when the provider declares `scope-federated/v1` and its local `operation_deferral` map has the JSON boolean `true` for `tool:<name>` or `management:<name>`, respectively. Other values and keys do not mark an operation. Exposure and the other operation filters still apply; the mark never exposes an otherwise hidden operation.
- **Receiver.** Only the JSON boolean `true` marks an operation as deferrable. Any other value means not deferrable and does not drop the operation. On a session without negotiated `deferred-v1`, a received mark is ignored. The translated catalog and its persisted away-state copy retain the mark, so an origin can use the last fresh catalog while the peer is away. The serving side still checks the current provider before admitting a deferred call; a catalog mark is not authority to bypass that check.

- A receiver applies a snapshot iff `generation` exceeds the last applied generation for the peer's current incarnation; an unseen incarnation (peer's store was recreated) resets the expectation and any generation is accepted as the new baseline. Stale generations are ignored silently.
- **Identifier validation (receiver, during §7.2 filtering):** `module_id` and tool `name` MUST be 1–128 bytes of printable ASCII excluding `:`, `.`, and whitespace; entries failing this are dropped (module or tool respectively).
- **Unusable module entries:** a receiver drops a non-object entry, an entry with a missing, wrong-typed or invalid `module_id`, every entry carrying a repeated `module_id`, a module with repeated tool or operation names, or a module with more than 256 surviving operations. Repeated ids are detected before surface filtering, so an unusable copy cannot let another copy win; repeated names are detected before execution-mode, kind, or delivery filtering. Each dropped module entry produces one WARN log line. Dropping an entry never rejects the snapshot: the remaining usable modules still apply, even if none remain. Only an unusable catalog frame (wrong type, bad `generation`, non-object body, or `modules` that is not an array, including a missing `modules`) rejects it, subject to §5.0 strict-JSON validation and the explicit local-daemon protection caps in §7.2.

### 7.2 Exposure filtering — both directions

- **Before send (serving side of the future calls):** the snapshot contains **only** surfaces present in the profile's exposure allowlist for that peer — tools on the `tool` axis, management operations on the `operation` axis (r4) — and only modules with ≥ 1 exposed surface entry. An unverified peer's allowlist is defined as empty, so it receives an empty snapshot until the operator confirms it. The unexposed surface is not merely refused at call time; it is **invisible**.
- **Role fidelity (r4):** the re-exported subc manifest advertises exactly the surface kinds that survived filtering — ToolProvider iff any tools, ManagementSurface iff any operations. It never advertises a role the filter emptied, and never advertises capabilities the relay cannot honor (`emits_push` is always `false` in v1: the relay drops non-terminal push frames, §8.5).
- **Before typed decode (receiving side):** the body is handled as a **raw JSON document** (design §6.5). The receiver filters and translates — drops unknown fields, unknown `execution_mode`/`concurrency` values (dropping the whole tool / module respectively), tools with non-string names, module ids containing `:` — and only then constructs the typed local `ModuleManifest` it HELLOs into its subc. A newer peer's vocabulary cannot fail a closed-enum decode because the closed enums are only ever built from the filtered document.
- **Catalog cardinality caps (r6).** A re-exported catalog turns remote-influenced data into LOCAL provider registrations — the trust boundary where one peer could exhaust the local daemon. The caps split into two classes with DIFFERENT obligations, because a sender can only be held to what it can compute:
  - **Class A — normative wire caps (sender-computable, fixed protocol constants):**
    ≤ **64** surviving modules per peer; ≤ **256** surviving tools per module;
    ≤ **256** surviving operations per module; raw `catalog` frame body ≤
    **1 MiB** = `min(negotiated max_body_bytes, 1_048_576)` — the smaller
    negotiated cap always wins — enforced at frame assembly (§5) after the
    `catalog` header is parsed and BEFORE any body byte is buffered (strict-JSON
    parsing is DOM-first; the body bound is the only bound on parse allocation,
    and it also governs the incomplete-frame allocation for catalog frames).
    All Class-A quantities are computable by the sender from its own exposed
    snapshot. A compliant sender MUST NOT emit a snapshot exceeding any of them
    (see sender suppression below). On receive, more than 256 surviving operations
    drops only that module with one WARN (§7.1), never the snapshot. The 64-module
    cap counts only modules that retain a usable surface after all module drops.
    The module-count and per-module tool-count caps remain whole-snapshot
    rejections because they bound LOCAL daemon provider registrations and the
    tools registered in each provider; truncation would make routing
    order-dependent and attacker-selectable. Those caps and the pre-buffer body
    cap protect local resources and remain §12 protocol violations: session
    close via the existing session-loss teardown withdraws that peer's existing
    re-exports until a later established session delivers a compliant snapshot.
  - **Class B — receiver-local resource guards (NOT sender obligations):** the
    aggregate translated-manifest size this receiver would register for the peer
    (bounded by local implementation budget), and any cross-peer aggregate
    re-export budget the receiver maintains. These depend on receiver-local
    serialization (the `fed:<fp>:` prefix, locally-stamped trust/binding fields)
    that a sender CANNOT compute, so exceeding them is NEVER attributed as peer
    protocol violation: the receiver refuses the snapshot as a local-resource
    refusal (stable health reason + bounded structured log, no §12 violation,
    incumbents preserved for cross-peer budgets), and MAY keep the session open.
    A compliant peer within all Class-A caps will not trip Class-B guards under
    the receiver's documented budgets; if it does, that is the receiver's
    capacity story, not the peer's fault.
  - Caps count SURVIVORS (entries that pass the drop-filter above), so a peer is
    never penalized for future-vocabulary entries the receiver legitimately drops.
  - **Atomic validation, in order: Class A → freshness → Class B → apply.** (1)
    strict parse + filter (including module drops) + every remaining Class-A
    check; a rejecting Class-A failure is a §12 violation (session close), and
    because it runs FIRST it OVERRIDES Class B — a
    snapshot failing both classes is always a protocol violation, never a mere
    local refusal. Class-A validation runs BEFORE any stale-generation freshness
    discard, so an over-cap snapshot is a violation regardless of its generation.
    (2) freshness/generation check. (3) Class-B preflight (receiver-local refusal
    only). (4) apply. All of (1)–(3) complete BEFORE the receiver advances its
    last-applied generation or mutates ANY provider state — a rejected snapshot
    leaves prior re-exports and generation untouched (Class-A rejections are then
    withdrawn by the session close, not by partial application).
  - **Serialized processing (per-peer AND process-wide):** at most ONE catalog
    body per peer may be assembled, queued, or parsed at a time (transport
    backpressure applies) — the 1 MiB body cap bounds one document. Because every
    configured peer could otherwise DOM-parse a 1 MiB catalog concurrently (and
    the Class-B re-export budgets run only AFTER parse, so they do not bound the
    transient parse allocation), the receiver MUST ALSO enforce a documented
    process-wide bound on concurrently assembled/queued/parsed catalog bytes across
    ALL peers; peers beyond it are transport-backpressured. The fed-module
    receiver's process-wide body-byte budget is **8 MiB**. Hitting this
    receiver-local scheduling bound is NEVER a peer protocol violation (Class B).
    **Clock credit:** time a peer spends waiting SOLELY on receiver-issued catalog
    credit consumes neither the §9 frame-assembly budget nor the staleness clock —
    both resume when credit is granted — so local contention can never be
    misclassified as an assembly-budget violation. The process-wide bound MUST
    admit at least one maximum-legal catalog, and scheduling MUST be
    starvation-free.
  - **Sender suppression (the Class-A MUST, made concrete):** a sender whose own
    exposed snapshot would exceed a Class-A cap MUST NOT send it. On entering the
    over-cap state (and on each session establishment while it persists) it sends
    a fresh-generation EMPTY snapshot instead — withdrawing its prior exposure,
    honest and wire-legal — and surfaces a stable local health reason naming the
    dimension, observed value, and limit. When the exposure fits again, the next
    full snapshot resumes normally. No new wire error is introduced. The body-byte
    cap is suppressed the same way: a snapshot whose serialized body would exceed
    `min(peer's announced max_body_bytes, 1 MiB)` is replaced by the
    fresh-generation EMPTY snapshot, never sent and never silently withheld.
  - This is observability + refusal, NOT an effect-ledger entry (the catalog has
    no ledger row).

### 7.3 Local re-export (behavioral requirements on the receiver)

Only a paired peer whose current roster class is `computer` may register
`fed:<fingerprint>:*` providers. An `app` or any other non-computer cannot
register providers by sending a catalog.

For paired `computer` peers only, reconnect-grace expiry leaves re-exports
registered as away. Every new call is refused locally with `fed_peer_away`, with
`ErrorBody.detail` `{ "machine": <roster name>, "away_since_ms": <u64> }`.
Exactly when the persisted catalog marks the called tool or management operation
`deferrable` (§7.1), the detail also carries
`"hint": "federation_call_when_online"`. The origin checks that mark once the
operation name is known, matching the module, surface and name. No other detail
member changes; unmarked or unknown operations receive no hint.
This origin-local not-sent terminal is minted before `begin_mutation`, seq
allocation and any `send_log` row; it never crosses the federation wire.
The last verified computer catalog is persisted locally so startup can restore
away providers. Reconnect clears away. Unpair, tombstone, verification loss and
a rejecting Class-A catalog violation (§7.2's normative wire caps) withdraw the
providers and discard the catalog.
Phones and sims retain their existing disconnect behavior.

Deferred-call unpair cleanup is two steps, not one transaction. Roster retirement
commits first; a separate transaction then marks the peer's queued deferred
requests `target_gone` and settles their still-unsettled `send_log` rows
`ambiguous`. A startup sweep repeats that cleanup after a crash between the two
steps. A `send_log` row that already has a final outcome (`recorded` or
`not_sent`) keeps it; only rows still waiting for one become `ambiguous`.
Suspension with the same roster pairing holds queued work and leaves unsettled
rows alone.

Deferred result notices use the computer name shown by local away notices,
captured when the request is submitted. A static profile name does not require
an account-registry row. The fingerprint is used only when no name is available;
later renames do not change stored results or notice retries.

- One loopback provider connection per (peer, remote module), module id `fed:<fp>:<module_id>`, one HELLO each, under the P2 `fed:` prefix reservation (owner nonce = the fed-module's own launch nonce). Unverified peers build **no** loopback providers even if they advertise a non-empty catalog.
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
  "surface": "tool",          // r4: "tool" | "management" — selects body contract + exposure axis
  "mutating": false,          // r4, requires effects-v1: demands a ledger row before dispatch (§8.8)
  "confirmed_watermark": { "incarnation": "6f0a…-uuid", "seq": 4600 },  // r4, optional, requires effects-v1 (§8.8)
  "deadline_ms": 300000,      // relative budget from serving-side receipt
  "framed": true              // r6.9, optional, requires framed-calls-v1: body = u32 BE head length, head, raw payload
}
```

Body: the request body from the origin's loopback provider route, forwarded per §8.3.

- **`surface` (r4).** `"tool"` → body is the v1 tool-call contract (`{name, arguments, …}`), exposure checked on the `tool` axis. `"management"` → body is the management contract (`{method, params}`), exposure checked on the `operation` axis against the parsed `method`; requires the serving peer to have advertised `mgmt-v1`. The field is REQUIRED on every call; a value outside the known set is refused with `fed_bad_call` (fail-closed — never guessed from body shape). Phase-1 peers never see it: an r4 origin talking to a peer whose hello lacked `mgmt-v1`/`effects-v1` omits all r4 fields and sends only `surface:"tool"`-semantics calls in r3 shape (no `surface` field at all); an r4 SERVING side treats an absent `surface` as `"tool"` (r3 compatibility — exactly the phase-1 wire).
- **`mutating` (r4).** Set by the origin from the surface's own mutability vocabulary in the peer's catalog snapshot: for tools, `execution_mode` (`mutating`/`unfenceable` → true); for management operations, `kind` (`mutate` → true, `query` → false — subc's shipped `ManagementOperationKind` carries mutability, and a `mutate` op crossing machines needs the ledger exactly as a mutating tool does). On an `effects-v1` session, `mutating` is REQUIRED on every call and `mutating:true` engages the §8.8 admission path; `mutating:true` toward a peer that did not advertise `effects-v1` MUST NOT be sent (origin refuses locally, `fed_effects_unsupported`).

- **`framed` (r6.9).** Optional boolean; absent means `false`, and any value other than a boolean is a header-schema violation (§5.0). `framed: true` is legal only on a session that negotiated `framed-calls-v1` (§6); on any other session it is a §12 protocol violation. It is named `framed`, not `binary`, on purpose: unlike a binary `call_frame` reply, the body is not wholly opaque, because the serving side must parse and authorize its JSON head. A framed body is:

  ```
  framed body:
    u32 head_len   (BIG-endian, unlike the little-endian fed-frame lengths; 1 ≤ head_len ≤ 65536)
    head           head_len bytes, a JSON object: the management call body {"method", "params"}
    payload        the rest of the body, raw bytes; MAY be empty
  ```

  The head is exactly the body of an unframed management call, with the same §5.0 and §8.3 rules. The payload is never interpreted, transcoded or re-encoded by the fed layer. A framed call is always `surface:"management"`; on another surface it is refused (§8.3). The whole fed-frame, head and payload together, must still fit the receiver's `max_body_bytes` (§6) independently of any per-operation limit. The framed-body-v1 vectors (subconscious `vectors/framed-body-v1/`, vendored in callosum as `test-vectors/framed-body-v1/`) are normative for this layout and for the framed `call` header.
- `deadline_ms` is always **minted by the origin** from the per-peer profile knob `default_deadline_ms` (default 300 000; §13) — the local loopback wire carries no deadline from the consumer, so the origin is the only place the number can come from. The serving side enforces it per §8.4.
- **Subscriptions are not calls (r6.7).** A `call` is always unary: one request, any number of non-terminal relays, then exactly one terminal (§8.5). A held-open stream never travels as a `call`, because it would occupy a serving-side §8.7 execution permit until its terminal, and N of them would exhaust `max_in_flight` and starve every later call with `fed_busy`. Subscriptions instead have their own feature, frames, limits and flow control: §8.9, under the `subscribe-v1` feature (§6). A subscription holds no execution permit, no deadline and no ledger row. A unary `call` to a watch operation is refused `fed_not_exposed` (§7.1). Callosum originates `subscribe` for a claimless local caller's re-exported watch on a negotiated session (§8.9); it never represents that watch as a unary `call`.

### 8.2 effect — end-to-end correlation (full v4 §6.1 shape, day one)

- `effect_id = (origin_static_pubkey, incarnation, seq)`. The wire carries `incarnation` + `seq`; the **origin pubkey component is always bound from the authenticated session** (I5) — a claimed-origin field does not exist, so forging another origin's ids is structurally impossible.
- `incarnation`: UUID v4 (lowercase, hyphenated), minted when the fed-module's managed store is created and persisted in it. Store loss/recreation mints a new incarnation — post-loss ids can never collide with pre-loss ids.
- `seq`: monotonic per incarnation, across all peers. JSON number; MUST be < 2^53 (fail-loud abort if ever approached). **Block reservation** keeps it durable without per-call fsync: the origin persists a reservation high-water in blocks of 1024, mints from RAM within the reserved block, and on restart skips to the next unreserved block — seq can never regress within an incarnation even after a crash that loses in-memory state.
- Baseline (r3 / non-`effects-v1` sessions, and ALL pure calls): effect ids are minted and transported with **no send-log and no dedup ledger**. The serving side treats `effect` as an opaque correlation key with one uniqueness duty, scoped **per authenticated peer, across all of that peer's concurrent sessions** (not per session — rotation and reconnect must not open a duplication window): a `call` whose `effect` equals one currently in flight, or one of the peer's most recent 4096 settled effects (bounded in-memory ring, not a durable ledger), is refused with `fed_duplicate_effect` and **never dispatched**. A correct origin never re-sends an effect id outside §8.8's reconciliation, so a duplicate here is always a peer bug or replay attempt. **Lifetime of the in-memory authority:** the ring is bounded by the serving PROCESS and by the peer's runtime registration — process restart, and a full rendezvous withdrawal followed by rediscovery (which tears down and re-creates the peer's runtime), legitimately reset it. Session replacement, rekey, reconnect, and dormancy within one registration MUST NOT reset it (that is exactly the cross-session duplication window this clause exists to close). On `effects-v1` sessions, MUTATING calls graduate to the §8.8 durable ledger (which subsumes this duty with real dedup-with-recorded-outcome); pure calls stay on the ring.

### 8.3 Exposure enforcement — parse, check, re-serialize (normative)

The tool name lives **inside** the body (the v1 provider tool-call contract: `{ "name", "arguments", "progress_token"? }`). A separate tool field in the fed header would create a check-vs-use split (header says `read`, body says `bash`). Therefore:

1. The serving side parses the body under the §5.0 strict-JSON rules into the typed v1 tool-call contract — `name` (string), `arguments` (object), optional `progress_token`, plus a flatten-map that preserves unknown fields. A body that fails strict parsing (including duplicate keys at any level) → `fed_bad_call` error frame, nothing forwarded.
   **The one refused known field is `preset`** (subc-protocol 0.29 `ToolCallRequest.preset`). A preset is chosen by the session's owner and forwarded by its carrier, and a remote peer is neither. The forwarded call is also unscoped, so it can't be stripped instead: a multi-preset provider gives an unscoped call without a preset its local default, which can be more than the peer asked for. A body carrying `preset` at its top level → `fed_bad_call` naming the field, nothing forwarded. If federated tool exposure is ever wanted, the preset belongs on the expose entry and the serving side sets it, never the peer.
   **Numbers must survive re-serialization exactly.** The parsed object holds each number as a 64-bit integer or an IEEE double, so step 4 can change a number's value: `12345678901234567890123` would go out as `1.2345678901234568e+22`, and `0.10000000000000000555` as `0.1`. A body containing any number, at any depth and in any field, whose exact decimal value differs from that of its re-serialized form → `fed_bad_call` naming the number, nothing forwarded. A spelling change that keeps the value is not refused (`1E2` goes out as `100.0`, `-0` as `-0.0`). A peer that needs more precision sends the number as a string.
2. The exposure check runs against the **parsed** `name` + the profile allowlist for the session's peer (checked per call, against the *current* profile — a catalog snapshot the peer holds is never an authority for what is exposed now). An unverified peer's allowlist is defined as empty here too.
3. Not allowed → `fed_not_exposed` error frame. **The call must not touch local subc in any way** (no route open, no frame) — the charter's refusal acceptance is asserted at this boundary.
4. Allowed → the serving side **re-serializes the parsed object** and forwards those canonical bytes on the loopback route. **The executed body is that canonical re-serialization, not the peer's bytes:** member order, whitespace, string escapes and number spelling may differ from what the peer sent, and only the values are preserved (step 1 refuses a body whose numbers would not be). The checked object and the executed object are the same value by construction. For a framed call (r6.9) the executed body is the canonical re-serialized head plus the payload unchanged, re-framed with the head's new length and sent with `FLAG_BINARY` (see the framed paragraph below). Defense in depth with §5.0: strict parsing already rejects duplicate keys outright, and re-serialization guarantees that even a parser bug that let a divergent document through cannot ship bytes that differ from what was checked.
5. `module` not in the current exposed set for that peer → `fed_unknown_module`. A tool that was exposed but has since vanished from the local module's provides-list is **not** the fed layer's problem: the call forwards and the module's own typed error passes through verbatim (P1 semantics, same as local behavior).

**A module whose sharing is not known yet → `fed_not_ready`.** A peer can hold an operator's approval for a module through a named sharing switch (push-wire.md, "Named sharing switches"). The approval only becomes exposure once the module declares what the switch covers, so it depends on the serving side's local catalog. After a restart a module can register some seconds after callosum starts, and until then its switches are unknown, not off. So a management call to a module the peer holds such an approval for (any approval other than off) is refused `fed_not_ready`, with nothing forwarded, while that module is missing from the serving side's last installed local catalog, or is listed there without a usable sharing declaration. This check comes after the call-shape, route and device-class checks and the never-federate list, and before `fed_unknown_module` and `fed_not_exposed`. The dispatch fence gives the same answer when this happens after the call was checked. It is sent only before ledger admission and before the dispatch fence lets the call run. A switch the operator turned off, an unpaired or untrusted peer, and a declaration that no longer includes the share or the operation keep their definite refusals.

**Management calls get the same discipline (r4).** For `surface:"management"`: strict-JSON parse of the body into the management contract — `method` (string, operation identifier rules incl. dots), `params` (object), flatten-map for unknown fields; parse failure → `fed_bad_call`. The step-1 refusals apply unchanged: a top-level `preset` (the management contract has none today; refusing it on both surfaces keeps a later contract version from opening the same hole) and any number that would not survive re-serialization exactly → `fed_bad_call`. Exposure check runs against the parsed `method` on the OPERATION axis of the profile allowlist (a string exposed as a tool name never admits a management method, and vice versa — the axes are disjoint by construction). Allowed → re-serialize and forward on a `RouteTarget::ManagementSurface` loopback route. The check-vs-use guarantee is identical to tools: checked object and executed object are the same value by construction.

**Consumed services and the phone vault exception.** Modules callosum consumes
(`claustrum`) may expose static management operations to current roster computers,
except for these nine phone-only management operations:
`secret.home`, `secret.phone_keys_register`, `secret.deposit_keys`,
`secret.deposit`, `secret.approve`, `secret.list`, `secret.delete`,
`secret.revoke_grant`, and `manifest.approve`. Phones deposit sealed secrets
and post signed approvals straight to the vault, ask any vault which computer
holds the account's secrets, and approve a bot's GitHub App gaining a
repository.
Each operation must still appear in the peer's effective exposure, and each call
checks the current roster cache through its `fed-phone:<fingerprint>` identity;
the forwarded harness is never `callosum-self`, the identity reserved for
callosum's own vault calls. Computer, simulator, and unknown
classes are refused for these operations, including after a phone is reclassed.
Other vault operations require a static profile assigned exclusively to roster
computers. Startup, CLI load/save, and live profile reload validate those assignments;
calls, subscriptions, and catalog generation recheck the current roster class.
Simulators, apps and unknown classes receive no vault operations. All vault tools and
organization-grant vault exposures remain excluded. Phone operations do not admit
watches or share sessions; all vault entries in `share_operations` are rejected at
profile load. Computer-class module-route permission is not exposure authority,
and the never-federate list still applies.

**Callosum's own operations: the phone consent-key exception.** This is the one
place a peer reaches an operation callosum serves itself, and the one place a
management call is admitted without an entry in the peer's exposure. Exactly two
operations on module `callosum`, named by full method in one fixed list, take the
place of the exposure check (`fed_unknown_module` and `fed_not_exposed` on the
OPERATION axis): `callosum.consent_key_register` (kind `mutate`) and
`callosum.consent_key_status` (kind `query`). Nothing else changes for them: the
call-shape, mgmt-v1, never-federate, mutability and ledger rules apply as to any
management call, and the final-start fence rechecks them. They are admitted only
from a peer whose live roster class is `phone`, whose trust is verified, and whose
current session's release-build proof (App Attest on iOS) verified (§3.6.1; the session's routes carry
`build_class: production`). Every other peer, including a simulator, a phone on a
session without a verified assertion, a computer, and a phone reclassed away from
`phone`, gets `fed_not_exposed`, exactly as for an unexposed operation, so the
exception reveals nothing. They are never forwarded to the local daemon: callosum
answers them from its own store. No local caller reaches them, and no expose
profile lists them. A session that qualifies finds both operations under module
`callosum` in its catalog snapshot (§7.1); one that verifies its assertion after
its first snapshot receives a new snapshot listing them.

They hold the phone's config-approval key: a P-256 key held in the phone's hardware
key store (the Secure Enclave on iOS, Android Keystore/StrongBox on Android) that
needs a fresh biometric or device-passcode check for every signature, which the phone uses
to sign its answer to a settings-change card (`ck-config-consent/v2`; vectors in
`test-vectors/config-consent-v2/`). Callosum keeps one key per pairing of the
phone; unpairing, re-pairing and roster retirement delete it, and it is never part
of a trust export.

- `callosum.consent_key_register {"public_key": "<base64url>"}`: `public_key` is
  the uncompressed SEC1 P-256 public key (65 bytes, `0x04` prefix), unpadded
  base64url; `params` has no other member. The reply is
  `{"state": "registered" | "already_registered" | "replaced", "fingerprint": "<64 hex>"}`,
  where `fingerprint` is the SHA-256 of the 65 key bytes. Registering the key
  already registered for this pairing answers `already_registered` and changes
  nothing. A different key replaces the registered one (after a reinstall or a
  Keychain wipe) and answers `replaced`; the computer then tells the person with a
  user notice, "<phone name> registered a new approval key". A failed notice is
  logged and never undoes the replacement.
- `callosum.consent_key_status {}`: `{"state": "registered", "fingerprint": "<64 hex>"}`
  for the key registered under the phone's current pairing, or `{"state": "none"}`.
  The phone reads it after connecting and registers when it sees `none` or a
  fingerprint that is not its own key's.

Every successful reply from either operation also carries `computer` (this
computer's static public key, 64 lowercase hex), `device_fingerprint` (the
calling phone's fingerprint, 32 lowercase hex) and `pairing_id` (the calling
phone's current pairing, `<incarnation>:<ceremony counter>`). These fields are
present even with `state: "none"`; `fingerprint` is absent in that state.
The phone copies the three identity values verbatim into its signed statement.
After re-pairing, status returns the new `pairing_id` with `state: "none"`, so
the phone registers its key again before approving a card.

The signed statement is RFC 8785 (JCS) canonical JSON with exactly nine string
members: `v: "ck-config-consent/v2"`, `computer`, `device_fingerprint`,
`pairing_id`, `elicitation_id`, `plan_digest`, `base_revision`, `decision` and
`issued_at_ms`. The phone copies `elicitation_id` and the plan fields from the
card it rendered; the id must equal the card id `consent.request` returned to
callosum, and the plan fields must equal that card's binding. Callosum retains
its private `correlation` in the binding; it is not a signed member. A v1
statement is refused at the `parse` check with reason code `signature`.

A malformed key or params answers the module error `consent_key_invalid`; a store
failure, or a phone with no roster row, answers `consent_key_unavailable`. Both
change nothing.

**Framed management calls get the same discipline (r6.9).** For a `call` with `framed: true` the serving side, before any admission state exists, checks in this order:
1. **Surface.** A framed call off the management surface (`surface:"tool"`) → `fed_payload_not_accepted`, before the body is read. Subscriptions cannot be framed. Share calls permit `framed: true` only under `share-v2` (§3.7, §8.10); any other `framed` member in a share header is a header-schema violation.
2. **Framing.** Splits the body into head and payload per §8.1. A body shorter than 4 bytes, `head_len` of 0 or over 65 536, a `head_len` longer than the rest of the body, a head that is not JSON, or a head that is not an object → `fed_bad_call`, nothing forwarded.
3. **Head.** Parses the head under §5.0 into the management contract exactly as an unframed body: duplicate keys, a bad `method`, a missing or non-object `params`, a top-level `preset`, or a number that would not survive re-serialization → `fed_bad_call`.
4. **Authorization.** Checks the head exactly as an unframed call: `fed_not_ready` for a module whose sharing is not known yet (above), `fed_unknown_module`, then `fed_not_exposed` on the OPERATION axis against the parsed `method`, including the never-federate list and the watch refusal of §7.1. These come before the payload checks, so a peer learns whether an operation accepts payloads only for an operation it may call.
5. **Declaration.** An operation without a valid declaration in the CURRENT local catalog (§7.1) → `fed_payload_not_accepted`. While the serving side holds no local catalog (during its startup) no declaration is known, so every framed call that passes steps 1–4 is refused this way.
6. **Size.** A payload longer than the operation's `max_bytes` → `fed_payload_too_large`. A payload of exactly `max_bytes` is admitted.
7. **Mutability.** The §8.8 mutability-stale check, exactly as for an unframed call.

The framed refusals (`fed_bad_call` for steps 2–3, `fed_payload_not_accepted`, `fed_payload_too_large`) are answered before admission, like every refusal above: no ledger row, no execution permit, nothing dispatched, so each proves non-execution (§8.8 `not_sent`). **The executed body is the canonical re-serialized head plus the payload unchanged:** the serving side re-serializes the parsed head as numbered step 4 of §8.3 does for a JSON body, prefixes it with its own new big-endian length, appends the payload byte for byte, and forwards that framed body on the `RouteTarget::ManagementSurface` loopback route as a subc REQUEST with `FLAG_BINARY` set. A JSON call never sets the flag. The §8.8 ledger keys a framed mutating call by its effect id like any other; request bodies, framed or not, are never stored. The audit row records the method and the payload length (`payload_bytes=N`), never the payload bytes.

### 8.4 Serving-side execution context

- The serving fed-module opens (or reuses) a loopback consumer route per (peer, module) with:
  - `BindIdentity` carries no project on peer call, watch and share routes. Legacy profile `bind_identity.project_root` values remain accepted and ignored. Session is profile-authored. Harness is callosum-stamped as `fed-<class>:<peer fingerprint>` using the authenticated peer's live roster class: `fed-phone:` denotes an operator-declared phone, `fed-sim:` an operator-declared simulator, `fed-app:` an operator-declared calling-only app, `fed-computer:` an operator-declared computer running callosum on any operating system (new pairings bind its machine id; this class was spelled `mac`, stamped `fed-mac:`, before store schema 49), and `fed-unknown:` a legacy NULL class. Fingerprints use the standard 32-character lowercase peer fingerprint. Nothing identity-like from the wire is consulted. Local operator gates admit only `fed-phone:`; simulators have same-user-accessible keys and do not convey operator authority. A profile still carrying `bind_identity.harness` fails to load with an error that callosum now sets it.
  - `consumer_identity` = the fed-module's own module id + launch nonce, so the local principal is `reserved:<fed-module-id>`.
- Callosum's own vault reads and watches carry no project and use the single self-bind constructor with harness exactly `callosum-self`, never a peer stamp. Callosum declares `bind-no-project/v1` in its registration manifest because its bind handlers do not read a route project. A vault re-export (`fed:<fp>:claustrum`) accepts binds and calls only from the daemon-attested `reserved:claustrum` principal, including after a reconnect.
- Per-call `corr` on that route is allocated locally; the (effect ↔ route corr) mapping is serving-side state, never on the wire.
- `deadline_ms` ∈ [1, 3 600 000] (1 h max — an unbounded deadline pins serving-side state; violation of the range is a §5.0 header-schema violation). It is enforced serving-side from receipt.
- **Terminal-winner rule (normative, race-free):** per effect, the serving fed-module processes settlement events on one serialized path (monotonic clock); the FIRST of {loopback terminal frame arrives, deadline expires, cancel-abort, partition/shutdown} wins and produces the single terminal `call_frame`. Everything after the winner — including a loopback terminal that arrives one tick after a `fed_deadline` was emitted — is dropped for that effect (plus a loopback CANCEL for the abandoned corr when the winner was not the module's own terminal). Two implementations observing the same event order MUST emit the same terminal.
- Audit (design §5.6): successful allowed pure calls are counted in `read_summary` rows per (peer fingerprint, module, operation, UTC minute); all other events retain individual local audit records — timestamp, peer fingerprint, effect, module, tool name, decision (`allowed` | refusal code), terminal outcome code, duration. Mutating calls, refusals, errors, ambiguous outcomes, replays, subscription lifecycle, pairing and roster events are unchanged. All rows share the same hash chain in the managed store; arguments and result bodies are never recorded (I3/I4). This is local accounting only, not a wire change. Retention (r6.2): the audit log is bounded, not append-forever — rows older than `audit_retention_ms` (and, under storage pressure, beyond `audit_max_rows`) are pruned oldest-first in bounded batches; each prune atomically advances a checkpoint seal (the pruned prefix's terminal row id + hash) that becomes the chain's verification root, so tampering with any RETAINED row remains detectable. The seal itself is only as trustworthy as the local store (an attacker with store write access can re-seal — the audit log is local evidence, not a remote-attestation surface). Pruning is fail-open: it never blocks or fails an append, a call, or an admission.

`read_summary` is an ordinary v3 audit row, not a new schema or hash format.
Its peer/module/tool columns identify the key; `ts_unix_ms` is the minute start,
`incarnation` is empty, `seq` is zero, `outcome` is `response`, and `duration_ms`
is NULL. JSON `detail` contains `minute_start_unix_ms`, `call_count` (successful
responses only), `error_count` (pure-call errors/ambiguous outcomes, still
individually recorded and excluded from call_count and latency aggregates),
`errors_recorded_individually: true`, and `latency_min_ms`, `latency_max_ms`,
`latency_total_ms`. A bucket with errors only has call_count zero and NULL min/max.
Individual effect IDs, completion timestamps and per-call latencies are dropped
for successful reads; no request/result contents are added. Latencies already
available at completion are aggregated without another clock or store read.

The bounded in-memory worker flushes at UTC minute boundaries, on drain and on
shutdown, through the existing audit batch writer. It accepts at most 1,024
distinct keys and 1,024 queued observations; a full key set flushes early, while
a full queue applies backpressure without dropping any individual event. Early
flushes (capacity, drain or shutdown), or a completion queued across a minute
boundary/clock adjustment, can split a key/minute into partial rows;
sum their counts and totals, take min/max across their latencies. A crash may
lose the open minute's read counts; this is accepted because reads change
nothing. The forwarder waits for in-memory counting before handing off a read's
successful terminal; closed-minute commits gate later acknowledgements. A slow
writer therefore backpressures later reads instead of acknowledging several
volatile minutes. The closing minute remains at risk until its commit finishes.
Summary append failures are logged and the bounded batch is retried before
accepting later reads. Individual event durability is unchanged. The per-read
caller only queues summary accounting and waits for acknowledgement; it takes
no store lock and performs no store I/O. The worker writes summary batches
through the audit writer, and boundary/capacity backpressure can delay that
acknowledgement. Pure admission still reads the serving ledger as before.

### 8.5 call_frame

Header:

```jsonc
{
  "type": "call_frame",
  "effect": { "incarnation": "6f0a…-uuid", "seq": 4711 },
  "k": "response",     // response | error | push | stream_data | stream_end
  "binary": false,     // module BINARY flag; false on errors or omitted bodies
  "last": true,        // loopback LAST flag, relayed verbatim
  "body_omitted": false // optional; true only for a recorded replay whose body exceeds the cap
}
```

Body: the loopback frame body, verbatim (opaque). When `body_omitted:true`, `body_len` MUST be 0; a non-empty body is a header-schema protocol violation. An omitted replay is NON-SETTLING at the origin.

- A module response's loopback BINARY flag is relayed verbatim into `call_frame.binary`, alongside its unchanged raw body bytes. An unmarked response has `binary:false`. Error terminals, whether emitted by the module or minted by the federation layer, are always `binary:false`.
- `k:"response"` and `k:"error"` are **terminal** for the effect; anything after a terminal frame for the same effect is ignored. `push` / `stream_data` / `stream_end` are non-terminal relays (progress etc.) and MUST be forwarded in loopback arrival order. Phase-1 conformance requires unary calls (`push*` then one terminal); held-open subscriptions never use `call_frame`, and travel as §8.9's `open`/`notice`/`end` instead.
- Error taxonomy is two-layer, distinguished by code prefix:
  - **fed-layer typed errors** (minted by a fed-module, `ErrorBody` JSON in the body, codes prefixed `fed_`): `fed_not_exposed`, `fed_unknown_module`, `fed_bad_call`, `fed_body_too_large`, `fed_busy`, `fed_duplicate_effect`, `fed_deadline`, `fed_cancelled`, `fed_target_unavailable` (loopback route died / module down / pre-dispatch failure), `fed_shutdown` (serving side closing), `fed_internal`, `fed_not_ready` (a module whose sharing switches are not known yet, §8.3; sent only before admission and dispatch). r4 (`effects-v1`): `fed_seq_fenced`, `fed_outcome_expired`, `fed_ledger_full`, `fed_effects_unsupported` and `fed_peer_away` (origin-local, never on the wire; `fed_peer_away` is not-sent-class and carries `{machine, away_since_ms}` detail plus the conditional `hint` defined in §7.3), `fed_dispatch_ambiguous` (control-class advisory: the serving side emits it for a ledgered effect whose local dispatch outcome cannot be proven — lost loopback response, dispatch-task death, or an ambiguous late join; the ledger row stays `admitted`, never settled with a fabricated outcome, and `fed_internal` is thereby reserved for failures that provably happened BEFORE execution). r4 bye codes: `fed_feature_downgrade`. r6.8 (`share-v1`, §3.7, §8.10): `fed_share_clock`, `fed_share_expired_id`, `fed_share_id_conflict`, `fed_share_outcome_withheld`, carried only by `share_result`; bye codes `fed_share_replaced`, `fed_share_expired`, `fed_share_done`, `fed_share_unsupported_transport`, `fed_share_unavailable`. r6.9 (`framed-calls-v1`, §8.3): `fed_payload_not_accepted`, `fed_payload_too_large`. r6.10 (§3.8): computer pairing bye code `fed_pairing_failed`, alongside §3.6's `fed_pairing_declined` and `fed_pairing_expired`. r6.13 (§3.9): bye and `bridge_refused` code `fed_bridge_unavailable`, sent only on a leaf bridge or in `bridge_refused`, which also carries `fed_busy`. r6.14 (§3.10): `remote_pair_refused` codes `fed_pairing_declined`, `fed_pairing_expired`, `fed_pairing_busy`, `fed_target_unavailable`, `fed_not_paired`, `fed_not_allowed`, `fed_not_account_device` and `fed_class_not_allowed`. Remote ceremony `bye` codes are `fed_pairing_failed`, `fed_pairing_declined`, `fed_pairing_expired` and `fed_class_not_allowed`. Reserved: `fed_ambiguous`.
   - **Effect-id disclosure (r4):** ambiguity-class terminal errors minted by the ORIGIN fed-module toward its local consumer (`fed_partition`, `fed_deadline`, `fed_shutdown` on the origin side) include `effect {incarnation, seq}` in their message suffix so the consumer/harness can later query `fed.effect_status`. This is an origin-to-local-consumer correlation contract in local-loopback vocabulary, not a fed-wire obligation.
   - A pure call whose local dispatch task panics also receives a sanitized `fed_dispatch_ambiguous` terminal with no panic text or host detail, because execution may have completed before the panic and neither `fed_internal` nor any other not-sent-class code can prove non-execution.
   - **module errors pass through except the reserved prefix** — `fed_` is RESERVED for fed-layer-minted errors. If a module `ErrorBody.code` carries that prefix, the serving relay wraps it as `executor_error` with the original code and message in a serving-authored `detail`, and the module's own `detail` is dropped. Every other module error relays as the module's `ErrorBody` (`k:"error"`): its `code`, `message` and `detail` values are preserved, but the body is re-serialized from the decoded error, so its bytes need not match what the module wrote. An error body larger than the origin's `max_body_bytes` is replaced by the serving-authored `fed_body_too_large` error body. The origin reads `fed_` codes as proof of non-execution, so verbatim relay of a squatting code could settle a module that DID execute as `not_sent`, licensing a retry that runs its mutation twice.
  - **Pre-dispatch local errors are consumed, never relayed.** Verbatim passthrough applies ONLY to errors a module emits on an established route in response to the forwarded call. Failures before dispatch — `route.open`/`route.bind` rejections, subc-minted errors (`target_unavailable`, `module_reloading`, `config_divergence`, …), connection failures — are serving-side local matters: their `ErrorBody.message` can carry local config diffs and paths (subc's verbatim-relay rule exists to put exactly that detail in front of the LOCAL user). The serving fed-module maps them to `fed_target_unavailable` (module down/reloading/unroutable) or `fed_internal` (anything else), logs the detail locally, and sends the remote peer only the sanitized code.
  - **`fed_target_unavailable` MAY carry a closed host-refusal hint (r6.4).** When the serving host refused the loopback `route.open` with a retryable code for the whole local retry window, the error body MAY carry `detail: {"host_refusal": <code>, "host_reason": <reason>}`, so a peer can tell a host that is starting a module from one that cannot run it at all. Both fields are drawn from CLOSED sets, and a value outside its set is omitted, never passed through:
    - `host_refusal` ∈ {`module_warming`, `module_reloading`, `target_unavailable`, `module_timeout`}: subc's retryable route-open codes.
    - `host_reason` ∈ {`declared_not_ready`, `required_capability_unprovided`}, and present only with `host_refusal: "module_warming"`. subc's reason vocabulary is open, so a reason added by a later daemon is omitted until this list names it.
    - Nothing else from the host's refusal crosses: not its message, and not the name of an unprovided capability, which states what is and is not installed on the serving machine.
    The hint changes no disposition. `fed_target_unavailable` stays proof of non-execution for an unledgered call (settled `not_sent` at the origin), and a ledgered effect gets this error only after the §8.8 `not_dispatched` proof row is durable (or an identical row is verified). A failed proof write, conflicting terminal, or completion-task failure MUST instead leave the call ambiguous; an unproven refusal still gets the §8.8 advisory. A receiver MUST treat an absent `detail`, an absent field, or an unknown field inside it as "no hint", and MUST NOT make a retry or settlement decision on the hint: it exists for what a user is told, not for correctness.
- On the origin side, terminal frames map onto the consumer's standard taxonomy: `fed_deadline` / session loss before terminal → the origin fails the local call as outcome-unknown class; `fed_not_exposed` / `fed_unknown_module` / `fed_bad_call` / `fed_busy` / `fed_ledger_full` / `fed_not_ready` — plus `fed_target_unavailable` / `fed_internal` when emitted provably before dispatch — → typed errors relayed to the local consumer verbatim (they are proof of non-execution, i.e. not-sent class; for ledgered effects see the exhaustive disposition table in §8.8).

### 8.6 call_cancel

`{"type":"call_cancel", "effect": {…}}` — best effort. Serving side relays a loopback CANCEL for the mapped corr; the call still settles with a terminal `call_frame` (the module's outcome, or `fed_cancelled` if the serving side aborted it before dispatch). A cancel for an unknown/settled effect is a no-op, never an error.

For LEDGERED calls (§8.8), cancel/deadline arms never abandon a dispatch that may already be executing: the fed terminal (`fed_cancelled`/`fed_deadline`) is emitted per the §8.4 terminal-winner rule, but the local dispatch runs to its own terminal and that outcome is persisted to the ledger — reconciliation and dedup then serve the truth ("the call you gave up on actually did X") instead of a fabricated certainty.

### 8.7 In-flight limits

`max_in_flight` bounds concurrent serving **execution** per peer — the count of
fed-owned local dispatches the serving side is actively running for that peer, not
merely admission decisions. Precisely:

- **One execution budget per authenticated peer static pubkey, across
  sessions.** Like the §8.8 ledger, the budget is keyed by the peer's static key,
  NOT by session. The current session's hello supplies the single `max_in_flight` budget; on
  redial the successor hello replaces it. Permits held by dispatches that outlive
  the old session are grandfathered and are not summed with the successor budget. The permit is owned by the **dispatch**, not the
  session — so a ledgered dispatch that outlives its origin session (§8.8 keeps it
  running to its truth) keeps holding its permit until it terminates or reaches
  its bound. A pure serving dispatch still running after a rotation close also
  keeps its permit until its own terminal or deadline (§9). Rotation detaches
  wire delivery without cancelling that dispatch (see §3.5, §9).
- **Slot acquisition sits at a fixed point in the §8.8 admission order:** AFTER the
  zero-dispatch checks (dedup-replay, expired-floor, fence, quota, exposure,
  body/surface validation) and BEFORE the durable `admitted` row write and
  dispatch. A dedup-replay, an expired/fenced/quota/exposure refusal, or any
  zero-dispatch answer acquires NO slot (they never dispatch, so they consume no
  execution capacity). The pure/non-effects-v1 duplicate-ring path acquires a slot
  the same way, immediately before its dispatch.
- **Permit lifetime by call class:**
  - *Post-acquisition, pre-dispatch (both classes):* after acquisition the permit
    is owned by the ADMISSION ATTEMPT, not yet a dispatch, and the receipt-anchored
    call `deadline_ms` remains armed across this phase — so a stuck/never-returning
    admitted-row fsync cannot hold the permit forever. Ownership-transition events
    (commit/dispatch-start vs abort) MUST be serialized into EXACTLY ONE transition:
    a PURE call transfers ownership to its dispatch at dispatch start; a LEDGERED
    call transfers at the acknowledged admitted-row commit (where
    `ledger_dispatch_max` begins); otherwise — deadline, cancel, session loss,
    shutdown, or write failure resolving first — ownership transitions to RELEASED
    (exactly once) and dispatch is permanently suppressed. Events before
    acquisition release nothing (the zero-dispatch refusals never held a permit).
    An admitted-row commit observed AFTER the release transition enters the orphan
    set immediately and never dispatches.
  - *Non-ledgered (pure) call:* after dispatch begins the permit is held until the
    local dispatch reaches an observed module terminal OR is abandoned per the
    §8.4 terminal-winner rule (deadline/cancel/shutdown). Released exactly once.
  - *Ledgered mutating call:* after commit the permit is held until the local
    dispatch reaches its module terminal OR its `ledger_dispatch_max` hard bound
    (§8.8). A `fed_deadline`/`fed_cancelled`/`fed_shutdown` advisory does NOT
    release it — §8.8 keeps the dispatch RUNNING past the advisory, so the permit
    tracks that real execution, not the origin's patience.
  - Every pre-admission failure and every admitted-row-write failure MUST release
    the permit exactly once.
- **Shared-budget capacity is single-valued across sessions.** The successor
  hello's `max_in_flight` becomes the one capacity; the old and successor capacities
  are never summed. On a DECREASE, existing dispatch permits are grandfathered —
  never revoked — and no new acquisition succeeds until usage falls below the new
  capacity. An INCREASE applies only to future acquisitions.
- At capacity, an excess `call` is answered immediately with `fed_busy` (typed,
  retryable-by-caller) with NO durable admitted row and zero dispatch. The serving
  side MUST NOT wait for a slot (waiting just relocates the queue) and MUST NOT
  force-cancel an older in-flight effect to make room (a force-cancel cannot prove
  the local module stopped and manufactures orphan ambiguity; an admitted mutation
  cannot be un-admitted). For a ledgered mutating call this `fed_busy` is
  proof-of-non-execution — the origin durably settles the send-log row `not_sent`
  before delivering the refusal to its local consumer (§8.5, §8.8); it is NOT one
  of the four non-settling advisories.
- **Scope precision:** the budget is a ceiling on concurrently OWNED/TRACKED fed
  dispatches, not a literal bound on all module-internal work. At the
  `ledger_dispatch_max` hard bound the serving side relays a best-effort loopback
  CANCEL, releases the permit, and leaves the effect in the orphan set
  (`ledger_complete:false` — the module MAY still be running); process-loss orphans
  are the same class. These abandonment cases are explicit exceptions so an
  implementer never holds a permit forever chasing a literal "all work" ceiling.
  What the wire sees at the bound: if no advisory has gone out for the effect yet
  (its `deadline_ms` is longer than the bound), the serving side sends the
  non-settling advisory `fed_dispatch_ambiguous` for it then, so the origin is not
  left waiting for its own deadline. If a `fed_deadline` or `fed_cancelled` advisory
  already went out, or the session is gone, nothing more is sent.
- The origin side SHOULD apply the peer's advertised limit locally (refuse or queue
  at its own edge) so `fed_busy` is the exception, not the regulator.

### 8.8 The effect ledger (r4, requires `effects-v1`) — design §6.1 on the wire

Everything here applies ONLY to calls with `mutating:true` on sessions where both hellos advertised `effects-v1`. Pure calls carry effect ids for correlation and NOTHING here touches them: no fence, no watermark, no ledger rows — not serialized by the mutating lane, though still subject to the §8.7 execution budget.
Because the peer retains no pure-call outcome for recovery, session loss after a pure call was written but before its reply requires the origin's local error to identify that call with `[effect:<inc>:<seq>]` (§3.5), unlike an unwritten call's suffix-free terminal.

**Ledger scope.** All ledger state — fence, dedup rows, watermark, confirmed range set, orphan set — is keyed by the **authenticated peer static pubkey** (plus origin incarnation), NEVER per session: the draining session, its successor, and reconnects all see one ledger. On an `effects-v1` session, `mutating` is REQUIRED on every `call` (absent → protocol violation §12); the absent-field compatibility rule applies only to sessions that did not negotiate `effects-v1`. An exact durable-ledger hit blocks re-dispatch regardless of the incoming call's `mutating` flag — the ledger is one admission namespace per peer, and a ledgered effect id can never be smuggled past it as a pure call.

**Feature stability.** Once a peer's ledger holds any live row for an origin, `effects-v1` is non-flappable for that pairing: a hello from the same static key that omits `effects-v1` while the origin holds unsettled ledgered effects is answered `bye {code:"fed_feature_downgrade"}` on the origin side (refuse the session, keep rows `unknown`, retry later) — silently proceeding would strand recovery with no legal `effect_status` path.

**I3/I4 carve-out (explicit; broker-confirmed).** The AUDIT log never stores arguments or results (§8.4, unchanged). The effects ledger is different by design necessity: it persists the opaque TERMINAL BODY of **ledgered mutating effects ONLY** — that body is the recorded outcome dedup re-serves; pure calls never touch the ledger, so the retained-body surface is exactly the mutation-outcome set, nothing broader — and nothing else (never call arguments). The trust analysis: the ledger lives on the serving machine, which executed the call and held the result anyway — persistence extends DURATION on the same trust domain, never AUDIENCE across machines. Bodies are stored opaque, never parsed or logged, encrypted at rest only insofar as the store is, and pruned by watermark or confirmation, plus grace. Bounds: per-peer ledger quotas (`max_ledger_rows_per_peer` default 4096, `max_ledger_bytes_per_peer` default 256 MiB, profile knobs); a mutating call that would exceed either is refused pre-dispatch with `fed_ledger_full` (typed, zero dispatch — the origin surfaces it; the fix is watermark advancement or quota raise). Byte-quota accounting is PROSPECTIVE (r6.1, receiver-local): an admitted effect charges the negotiated per-call body cap as a worst-case reservation until its outcome is recorded (actual size) or the row is pruned or definitively abandoned; `fed_ledger_full` fires when settled bytes plus outstanding reservations plus the new reservation would exceed the quota. The byte quota is a logical worst-case outcome-body commitment, not a stored-bytes-so-far meter — a peer whose negotiated body cap times its unresolved admissions reaches the quota is refused before dispatch even while stored bytes are far below it.

**Deferred mutations (`deferred-v1`).** A ledger row admitted with
`deferred:true` carries a persisted `deferred` flag and also charges a per-peer
deferred sub-quota: one quarter of the main ledger quota in both rows and bytes
(by default 1,024 rows and 64 MiB out of 4,096 rows and 256 MiB). The flag and
both quota usages survive restart. A deferred mutation reserves **1 MiB** in
both quotas, instead of the negotiated per-call body cap; its reply is capped
at 1 MiB (and remains subject to the negotiated cap). A larger reply is replaced
by the serving-recorded `fed_body_too_large` outcome, as for the ordinary cap.
Settlement reduces both byte charges to the recorded size. Admission,
settlement, orphan release (abandoned admissions and drained orphans),
`not_dispatched` recording and both pruning paths update the sub-quota in the
same transaction as the row and main quota. Once a newer attested origin
generation supersedes an incarnation, that incarnation's rows and bytes no
longer charge either quota. A `not_dispatched` row releases both byte
reservations but retains its row charge in both quotas until pruning. Thus the
default 64 MiB sub-quota permits at most 64 unsettled deferred mutations per
peer. If only the sub-quota is full, refuse `fed_deferred_quota_full` before
admission, with no row; if both quotas are full, `fed_ledger_full` wins. Pure
deferred calls write no ledger row and spend neither quota.

**Origin obligations (send-log, design §6.1):**
- Before the first network write of a mutating call: a durable (fsynced) `intent` row keyed by the effect id. After the write: mark `sent` (durability optional — recovery treats `intent` and `sent` identically). Before the local consumer sees any terminal: the outcome row is durable.
- **One ordered mutating lane per peer, across sessions.** The serving fence assumes mutating arrival order matches seq order; TCP guarantees order only within one session. The origin therefore never admits mutating seq N+k to the network — on ANY session — before every mutating seq ≤ N toward that peer has terminally settled or the sessions carrying them have been declared lost and their effects entered recovery. During rotation, new mutating calls wait through the drain and redial; mutating seq N+k is not written on the successor until every earlier mutating seq ≤ N has terminally settled or entered recovery. Pure calls are exempt from lane ordering, but calls issued after the rotation trigger park for the successor rather than moving to another session during the drain.
- The origin NEVER auto-retries a mutating call post-send. Re-sends happen only via recovery reconciliation (below) or an explicit caller decision — and both are dedup-safe by construction.

**Serving obligations (dedup ledger).** Durable per-(peer static pubkey, origin incarnation) metadata: high-water mark, orphan set, confirmed range set, **expired floor** (the highest seq pruned by retention), and a **ledger epoch** (minted when the serving store is created, exactly like the origin incarnation — a restored/recreated serving store is a NEW epoch and can never vouch for the old one's misses). The `ledger_epoch` advertised in hello is the serving ledger's proof boundary; recreating the store MUST mint a new epoch. **Restore boundary (operator contract):** epoch honesty proves store RECREATION, not point-in-time rollback — no store can detect its own rollback from the inside. Restoring a serving store from a backup/snapshot MUST mint a fresh epoch as part of the restore operation (the blessed `ck callosum restore` path does this); a rollback restore that resurrects an old epoch is OUTSIDE the exactly-once guarantee, and the origin-side regression tripwire (§ recovery below) exists to convert such an event from silent double-execution risk into a loud, durable alarm. Admission per mutating call, in order:
1. **Dedup:** exact recorded hit → re-send the RECORDED terminal (byte-verbatim body and the recorded binary flag), zero dispatch. The serving ledger persists the response's binary flag with its outcome body, including late outcomes recorded after an advisory. Error outcomes are stored and replayed with `binary:false`; stores upgraded from before binary-flag recording read existing outcomes as `binary:false`. A replay whose body exceeds the current negotiated cap sends an empty body with `body_omitted:true` and `binary:false`, without changing the stored outcome or its flag.
2. **Expired:** seq ≤ the expired floor (and not a recorded hit) → `fed_outcome_expired`, zero dispatch, never a fabricated outcome. (The floor stands in for per-row tombstones: anything at or below it was either settled-and-pruned or fenced when the floor advanced; a floor answer is honest for both.)
3. **Fence:** seq at-or-below the high-water mark → `fed_seq_fenced`, zero dispatch. (Unseen incarnation → fresh fence space; old-incarnation rows keep answering dedup until pruned.)
4. **Quota:** over either main per-peer ledger quota → `fed_ledger_full`, zero dispatch. For a deferred mutation, only after the main quota passes, over either deferred sub-quota → `fed_deferred_quota_full`, zero dispatch and no row. The new-call validation, final-hop deferrability check and placement in §8.11 run between the fence and this quota step.
5. **Execution slot (§8.7):** try-acquire one non-waiting execution permit from the per-peer-static-key budget. (The §8.3 exposure/validation checks run before quota, in the §8.11 receiver order, and are likewise zero-dispatch.) Failure → the serving side sends `fed_busy`, zero dispatch, no admitted row; the ORIGIN, on receiving it, durably settles its send-log row `not_sent` (proof-of-non-execution, §8.5). Every zero-dispatch answer — steps 1–4 above and the §8.3 refusals — acquires NO permit; only this step, on the path that actually dispatches, does. Ownership pre-commit belongs to the admission attempt and transfers to the dispatch at commit, released only per the §8.7 lifetime rules.
6. **Admission row, then dispatch, then outcome row.** A durable `admitted` row is fsynced BEFORE local dispatch; the terminal outcome row is fsynced BEFORE the terminal `call_frame` is sent. Outcome-before-reply makes a clean ledger answer authoritative; admitted-before-dispatch makes the crash window enumerable — on serving restart, every `admitted`-without-outcome row joins the ORPHAN SET for its origin, and `effect_status` for exactly those effects answers `not_found` + `ledger_complete:false`. For every other in-epoch, in-retention effect the ledger's answer is complete: miss = proof of non-execution.
7. **Retention:** a settled row lives until the origin's confirmed settlement watermark or a confirmed range naming it passes it, plus a bounded reachable-time grace (per-peer PROFILE knob `ledger_retention_grace_ms`, default 24 h); confirmation deletion waits for the same 24 h reachable-time grace as watermark pruning. Watermark pruning advances the expired floor; confirmation deletion removes only `recorded` and `not_dispatched` rows and does NOT advance the expired floor. Orphan-set entries are pruned by the watermark rule only, never by confirmation (the origin advancing its settlement watermark past an orphaned seq declares it durably settled-as-ambiguous on the origin side — the serving side no longer owes an answer). **Retention is floor-bounded by the watermark co-definition:** a configured retention below the age of any unsettled effect would break reconciliation; the fed-module REFUSES such a configuration fail-loud at profile load/reload (never clamps silently), and pruning never removes a row that neither the watermark nor a confirmed range has passed, regardless of the knob.

**Proven non-dispatch (r6.11).** A serving ledgered call MAY transition from
`admitted` to terminal `not_dispatched` only with a proof covering EVERY local
attempt: the SDK reports `never_forwarded() == Some(true)` and a typed
`not_sent_cause()` in {`RouteOpenRefused`, `RouteOpenAbandoned`, `BeforeQueue`,
`WriterCapacity`, `WriterRejected`, `DaemonRefusedBeforeForward`}. `InvalidResponse`,
`CompletionFailed`, absent proof data, and future unlisted causes are not proofs.
Implementations using subc-client-rs require 0.32.20 or a fixed successor: a
pending entry missing after writer handoff MUST count as possibly written,
yielding `OutcomeUnknown` rather than a retryable `NotSent`. Treating absence as
unwritten can poison the whole-call proof across retries, regardless of the
final cause.
The SDK must normalize a late `StaleRouteHandle` after any sent attempt into
`NotSent` carrying the accumulated whole-call bit; only a first-attempt stale
handle is a standalone proof. Capability resolution failures before route
selection, no connected consumer, and a late consumed-service harness refusal
after an identity or authority change also prove zero dispatch. That harness
check validates the local bound peer identity and requested operation before
any module send. Its ordinary check stays before admission and creates no
ledger row.

A data-plane refusal counts only with the daemon-origin bit on a connection
whose strict numeric daemon version is at least 0.37.15, which strips that bit
from module frames. The SDK trusts `ConnectionInfo.daemon_ver` from the
daemon-written connection file used by the successful authentication handshake;
the version is not HMAC-covered, and same-user tampering with that file is outside
the local trust boundary. Every `OutcomeUnknown`, every `Module`, cancel, bound
expiry, and any possibly-forwarded earlier attempt is NOT a proof. In particular,
`Module` errors with code `module_reloading`, `unknown_channel`, or
`stale_route_epoch` after the SDK resend MUST be ambiguous, not recorded as a
module outcome.

The guarded `admitted → not_dispatched` transition and its audit are one atomic
durable write, requiring the live reservation and releasing it exactly once.
The row retains its key, fence and row-quota charge, has NULL outcome fields,
zero reserved bytes and a terminal reachable-time age. Repeating the proof is
a no-op; any different terminal is a conflict, never an overwrite. A later
module outcome conflicts with the proof and MUST be refused and logged at error
level. The proof is neither deletion nor generic abandonment. A zero-reservation
proof row queued for orphan release is a terminal no-op and is never a restart
orphan. Its retention follows `recorded`: watermark pruning removes it and
advances the floor, while confirmation deletion waits for the same grace and
never advances the floor.

The live terminal is `fed_target_unavailable`, with only the closed §8.5 hint,
sent ONLY after the proof is committed or an identical terminal verified. Store
errors and completion failures leave the admitted row and emit ambiguity. If a
deadline, cancel or session close already determined the response sent to the
origin, persist the late proof and its audit in one durable completion
transaction and send no second frame.
Bound expiry and abort never derive a proof. A repeated effect id, including a
pure resend of an id previously admitted as mutating, MUST retain internal row
presence and receive
`fed_seq_fenced` with zero quota acquisition and zero dispatch, or
`fed_outcome_expired` at or below the floor; collapse the proof to complete
`not_found` only at the single/list status boundary in the answer order below.
Pure calls otherwise retain their in-memory path. No new wire word or hello
feature is introduced. Phone and older-origin recovery conformance remains a
release gate: complete `not_found` must settle `not_sent` only when the intent,
live hello and answer epochs agree, and must settle `ambiguous` otherwise.

**Ledgered terminal disposition (exhaustive).** Before consumer delivery, the origin durably classifies a ledgered effect's terminal as exactly ONE of:
- **`recorded`** — a body-present `response`, a module-originated `error`, a recorded replay, or the serving-recorded `fed_body_too_large` cap substitution (the cap-compliant terminal IS the recorded outcome, stored==transmitted).
- **`not_sent`** — a refusal that PROVES non-execution: `fed_claim_unsupported` (always before admission), `fed_not_deferrable` (the registered provider fails the final-hop deferrability check, §8.11), `fed_not_exposed`, `fed_unknown_module`, `fed_bad_call`, `fed_payload_not_accepted`, `fed_payload_too_large` (r6.9, §8.3), `fed_busy` (§8.7 step 5 — no admitted row exists), `fed_ledger_full` and `fed_deferred_quota_full` (quota refusals precede permit, admitted row, and dispatch), `fed_duplicate_effect` (cross-class collision below — refused before any admitted row or dispatch), `fed_not_ready` (§8.3: the serving side sends it only from checks that run before ledger admission and before the dispatch fence lets the call run, so the module never saw the call), and `fed_target_unavailable`/`fed_internal` ONLY when emitted under the §8.5 provably-before-dispatch rule. Both deferred refusals write no ledger row.
- **`ambiguous`** — `fed_claim_mismatch` (the effect belongs to a different claim), `fed_seq_fenced` (a fenced seq may be an admitted orphan whose outcome is unknown) or `fed_outcome_expired` (the effect may have been executed and pruned). Neither proves non-execution; neither is retried.
- **UNSETTLED, pending reconciliation** — the four NON-SETTLING control advisories `fed_deadline`, `fed_cancelled`, `fed_shutdown`, `fed_dispatch_ambiguous`, and any `body_omitted:true` replay: receipt MUST NOT settle the send-log or advance the confirmed watermark; §8.8 recovery reconciliation is the settler. `fed_dispatch_ambiguous` is reserved for a serving side that cannot prove whether dispatch executed.

`fed_duplicate_effect` is the NON-ledgered duplicate-ring refusal, with ONE
cross-class exception: the effect namespace is shared across call classes (§8.2,
and the exact-hit rule above applies regardless of the incoming `mutating`
field), so a LEDGERED call whose effect is currently owned by an in-flight
non-ledgered call — or sits in the non-ledgered settled ring — is refused
`fed_duplicate_effect` BEFORE any admitted row is written or permit taken. That
refusal proves this ledgered call was never dispatched (hence `not_sent`
above). A ledgered duplicate of a LEDGERED effect still resolves exclusively
through recorded replay, fence, or expiry (steps 1–3) and MUST NOT be answered
`fed_duplicate_effect`.

The pure-call ring retains only effect ids, not terminal bodies or binary flags:
a settled pure duplicate receives the non-binary `fed_duplicate_effect` error,
not a replay of its original response. A durable mutating outcome resent as a
pure call still takes the exact recorded-hit path above, including its binary
flag when the body is present.

**Ledgered deadline/cancel (settlement honesty).** For ledgered calls the §8.4 terminal-winner rule applies to WIRE DELIVERY ONLY: deadline expiry, cancel, and shutdown do NOT mint a recorded terminal (a `fed_deadline` recorded as THE outcome would be a fabricated certainty that dedup would then re-serve forever), and the advisory ends only the wire arm — the local dispatch keeps running. **A module terminal that arrives AFTER the advisory is NOT sent as a second `call_frame` (the winner already emitted), but it MUST be consumed, persisted to the outcome row, and used to release the §8.7 execution permit** — dropping it (a naive reading of §8.4 "later frames ignored") would make truth-persistence impossible and leak the permit. The hard lifetime bound is `ledger_dispatch_max_ms` (profile knob; default `2× default_deadline_ms`, cap 2 h — the fixed profile value per §13, NOT twice each call's own `deadline_ms`), measured from an absolute monotonic anchor at admitted-row commit. The origin classifies its own timeout locally as ambiguous (`fed_deadline` toward the consumer, effect id attached, NO ledger settlement implied). When the dispatch reaches its own terminal within the bound → outcome row fsynced as normal (a late `effect_status` then serves the truth). If the bound expires first → the dispatch is abandoned WITH a best-effort loopback CANCEL, the §8.7 permit is released, the effect stays in the orphan set (`ledger_complete:false` — the module may or may not have mutated), and serving-side route/corr state is released. Cancel behaves identically. **Cancel/deadline timing vs admission:** before a successful admitted-row fsync, a cancel/deadline may prevent dispatch entirely; after the admitted-row fsync it can NOT un-admit or suppress the dispatch (only stop the wire arm) — the mutation runs to its truth.

**Confirmed settlement watermark.** `confirmed_watermark: {incarnation, seq}` on origin→serving `call` and `keepalive` headers, **destination-scoped**: "every ledgered mutating effect THIS origin sent to YOU with seq ≤ N in incarnation I has durable origin-side settlement — recorded, not_sent, or ambiguous — and I will never need your recorded body for any of them again." (seq is minted globally across peers; the watermark toward peer P covers only effects sent to P — gaps belonging to other peers are vacuously settled for P's purposes.) Keyed per (peer static pubkey, incarnation) at the receiver. Monotonic per incarnation; a regressed watermark is ignored (restart windows legitimately replay older values).

**Confirmed effects (`effects-v2`).** `confirmed_effects: [{incarnation, from, to}, …]` on origin→serving `call` and `keepalive` is a destination-scoped promise: every ledgered mutating effect THIS origin sent to YOU with `from ≤ seq ≤ to` in that incarnation has durable origin-side settlement, and the origin will never need your recorded body for any of them again. Seqs minted toward other peers in the span are vacuously confirmed. The field is omitted when absent. A present array MUST contain 1–64 entries, each with a UUID-format `incarnation` and inclusive safe-integer endpoints `0 ≤ from ≤ to < 2^53` (including `{from:0,to:0}`); an invalid entry, zero or over 64 entries, or any other per-frame schema bound failure is a §12 protocol violation, rejecting the entire frame before its watermark or call is applied. A valid confirmation is stored per authenticated peer and incarnation even if that frame's call is refused, replayed, pure, or its watermark is absent or regressed, but not if inbound admission is fenced. The receiver ignores ranges without a ledger high-water mark, clips each range to that high-water mark and above any expired floor, excludes `admitted`-without-outcome rows, absorbs gaps with no row, and merges adjacent or overlapping ranges. A merged set exceeding **64 stored ranges per key** makes the entire frame's `confirmed_effects` a silent ignore with no bye; its watermark and call still apply. Confirmation is an optimization, not a change to the confirmed watermark, high-water fence or expired floor. Stored ranges are evicted only as the expired floor advances, not when the watermark advances. A re-send of a confirmed seq never executes: while its recorded row remains during the grace it gets the exact recorded replay (admission step 1); after confirmation deletes the row it gets `fed_seq_fenced` while above the expired floor, then `fed_outcome_expired` once watermark pruning lifts that floor past it.

**`effect_status` / `effect_status_result`:**

```jsonc
{ "type": "effect_status", "effect": { "incarnation": "…", "seq": 4711 } }

{ "type": "effect_status_result",
  "effect": { "incarnation": "…", "seq": 4711 },
  "status": "recorded",          // recorded | not_found | expired | confirmed | busy
  "k": "response",               // present iff recorded: the recorded terminal's kind (response|error)
  "body_omitted": false,         // present iff recorded: true when the body exceeds the current negotiated cap
  "ledger_complete": true,       // honesty bit, see below
  "ledger_epoch": "9b1d…-uuid" } // REQUIRED: the answering serving ledger's current epoch
```

- The serving side answers ONLY from ledger rows belonging to the querying peer's authenticated static pubkey — no exposure gating needed (a peer can only ever read its own outcomes).
- Every `effect_status_result` carries the answering serving store's current `ledger_epoch`; absence is a header-schema protocol violation.
- `status:"recorded"` → the body carries the recorded terminal's body verbatim; `k` gives its kind. A recorded body larger than the CURRENT negotiated `max_body_bytes` (the origin shrank its cap since recording) is answered `status:"recorded"` with `k` set and an EMPTY body plus `body_omitted:true` — the origin learns the outcome kind honestly and can re-negotiate a larger cap to fetch the body. `not_found`/`expired`/`confirmed` → empty body.
- **`ledger_complete` (honesty bit):** true iff the serving ledger can vouch that a missing outcome row means never-executed for THIS effect — false when the effect is in the orphan set, when the queried incarnation/seq range predates the current ledger epoch (post-restore), or after any pruning anomaly. `not_found` + `ledger_complete:true` + in-retention = proof of non-execution. `not_found` + `ledger_complete:false` = "I cannot know" — the origin records `ambiguous`, never `not_sent`.
- **Limits:** Single and list status queries do not consume §8.7 serving execution permits. They share one per-peer sustained-rate token bucket (profile knob, default 32/s, burst 32) and a bound of 16 concurrently outstanding queries. An N-id list costs N tokens, charged per id, and exactly one outstanding slot; insufficient tokens or slots refuses the whole list with `busy`, with no partial debit. Single and list queries are not coalesced: two concurrent single `effect_status` queries for the same effect get two lookups and two frames; an id in flight both singly and in a list also gets two lookups and two frames. Duplicate ids across two concurrent lists likewise get separate lookups and reply frames, one per list. Over-limit/over-rate queries get `status:"busy"` (or a whole-reply `busy:true` for a list), typed for legitimate retry; a sustained flood after the bucket falls below one token is dropped without response, but a peer holding at least one token is answered `busy` rather than silenced (even for a list needing more tokens). Staleness handles a dead session. Recorded-body replays obey the negotiated cap per the rule above.
- `status` field values: `recorded | not_found | expired | confirmed | busy` (`confirmed` requires `effects-v2`).

**List status query (`effects-v2`).** `effect_status_list` carries REQUIRED `query_id` and `effects: [{incarnation, seq}, …]`, 1–32 distinct ids in query order; each incarnation is a UUID-format string and each seq a non-negative safe integer. `effect_status_list_result` carries REQUIRED `query_id`, the answering store's REQUIRED `ledger_epoch`, and either `busy:true` with an empty `items` array and empty body, or `busy:false` with `items` in request order. Each item carries `{effect, status, ledger_complete, k, body_len}`: `k` is the recorded terminal's `response` or `error` kind only for `recorded` (the same field name as the single-result `k`; the `effects-v2` vectors pin it), `body_len` counts that item's included bytes (zero if none), and `ledger_complete` retains the single-result honesty rule. Included recorded bodies concatenate in item order inside the negotiated frame cap. If a recorded body cannot fit the remaining frame space but fits a single reply under the cap, the item has `body_deferred:true` and no included body; re-ask it singly. `body_deferred` is distinct from `body_omitted:true`, which means the body exceeds the negotiated cap and cannot be sent on that session; neither bit may appear on a non-recorded item. A `confirmed` item has no body. The whole-reply `busy` is never per item; every reply, including `busy`, carries one ledger epoch and echoes its request's `query_id` verbatim.

**List correlation and answers.** `query_id` on both list types is a JSON unsigned integer in 0..2^53 − 1 like `seq`, exactly representable by JSON decoders; missing, non-integer, negative or out-of-range values are §12 header-schema violations. Every list reply, including whole-reply `busy`, echoes it verbatim; it is the SOLE request/reply correlation, never the item list. Reusing a `query_id` while its request is in flight on that session is a §12 protocol violation; reuse after the reply is sent is legal. Each queried id, singly or in a list, answers in this order: a `recorded` row → `recorded` with its recorded kind and body under the negotiated cap; `seq ≤ expired_floor_seq` → `expired`; an `admitted` row without an outcome → `not_found` + `ledger_complete:false`; a seq inside a stored confirmed range → `confirmed`; a `not_dispatched` row or a plain complete miss → `not_found` + `ledger_complete:true`. An unknown stored state is an error, never a complete miss. A range may include a seq that never had a row. On a session without negotiated `effects-v2`, every seq that would answer `confirmed` answers `expired` instead, including one that never had a row; recorded, floor and orphan answers are unchanged. The serving side never answers `not_found` + `ledger_complete:true` for a seq inside a stored range. Every per-frame schema bound, including list length, entry shape, `query_id` and the §5.1 aggregate body length, is a §12 violation; the stored 64-range-per-key limit instead silently ignores that frame's confirmations without a bye.

**Recovery reconciliation (origin, on reconnect or restart):** every durable non-terminal row (`intent` OR `sent` — the intent-durable-bytes-maybe-sent crash window is exactly why both) is queried via `effect_status` once the peer is reachable, and NEW mutating admissions toward that peer wait until this reconciliation completes (the recovery barrier applies on every reconnect with unsettled rows, INCLUDING the first connect after an origin restart). Classification is epoch-conditioned:
- The origin persists the peer's advertised `(incarnation, ledger_epoch)` with each intent row. Every `effect_status_result` whose `ledger_epoch` differs from the LIVE session's HELLO epoch classifies the row `ambiguous` (the answering store is not the one the effect was sent under — this applies to every status value, including `busy`, before any retry policy).
- `recorded` (same epoch, body present) → settle with the recorded outcome. `recorded` with `body_omitted:true` → NOT settled; the row stays unsettled until a session with a sufficient cap fetches the true body.
- `not_found` + `ledger_complete:true` → durable `not_sent` tombstone ONLY when the answer's epoch, the live HELLO epoch, and the epoch persisted with the intent row all agree (provably never executed; the caller may re-invoke freely). A row whose persisted epoch is NULL (pre-epoch migration) or differs → durable `ambiguous`.
- `expired` or `not_found` without `ledger_complete` → durable `ambiguous` (surfaced, never auto-retried); unreachable → stays `unknown`, retried on next contact.
Settlement (any of recorded/not_sent/ambiguous) advances the origin's settlement watermark. A crash BEFORE the intent fsync leaves no row — the effect provably never left the machine, and the local consumer's `OutcomeUnknown` resolves to "nothing was sent" by the absence itself.

**Serving-ledger regression tripwire (origin obligation).** Before classifying misses, a reconciling origin queries its highest `recorded`-state row for the peer at the live epoch (the sentinel). A same-epoch `not_found` + `ledger_complete:true` answer for an effect the origin durably recorded as settled at that epoch is PROOF of serving-ledger regression (rollback or corruption): the origin durably POISONS that (peer, epoch) — the poison survives origin restarts and has no in-process clear — classifies subsequent misses at the poisoned epoch as ambiguous, never advances the watermark past the contradiction, and surfaces the poisoned state loudly in health. A peer presenting a NEW epoch (honest recreation) is unaffected. Sentinel eligibility is recorded-state rows only (`not_sent`/`ambiguous`/pre-epoch rows never poison), and `expired` answers do not trip it (the floor is an honest answer).

**Local status op:** `fed.effect_status {incarnation, seq} → not_sent | recorded(outcome) | ambiguous | unknown` — a management operation on the fed-module's OWN manifest (local consumers/harnesses); distinct from the wire exchange above. A missing send-log row is split by incarnation, the same proof boundary as the epoch conditioning above: a miss under the store's CURRENT incarnation means the intent fsync never happened in this database, so non-execution is proven and the answer is `not_sent` (a caller retry is safe); a miss under any OTHER incarnation means the row died with a recreated store and the effect may have executed remotely, so the answer is `ambiguous` — never `not_sent`, which would license a retry and risk double execution. A `recorded` answer carries `body_compacted` and, when present, `outcome_kind` and `outcome` (the recorded terminal body: its JSON value when it parses, otherwise a string). The local answer is capped at 1 MiB of recorded body: a larger body is left out and the answer carries `outcome_omitted:"too_large"` instead of `outcome`, so a caller can tell an omitted body from a recorded row that has none.

#### 8.8.1 Error outcomes for local callers of a re-export

This table applies to local tool calls and management operations (including
watches) on `fed:<fingerprint>:<module>` providers. It covers errors returned
by the federation layer, including route-bind refusals, not errors from the
local routing transport or the federation service's own management API.

**A pure (read-only) call is safe to retry regardless of its error code.** It
skips both the origin send log and the serving execution ledger; retrying a
watch opens a new stream (§8.9). Use the classes below to decide whether to
retry a **change request**. Branch on `code`, never on `message`:

- **Never sent:** the remote module did not receive this invocation. Retrying
  cannot repeat it, though the reason for the refusal may still apply.
- **Possibly forwarded:** the code alone does not prove non-execution. Do not
  resend the change. Treat a code missing from the table the same way for retry.
- **Module answer:** the remote module ran and returned an error; report it as
  the result of the invocation, not as a failure to send.

| Code | Class | Meaning |
| --- | --- | --- |
| `executor_error` | module answer | The module returned an error; this also covers a module error wrapped for using a reserved code. |
| `fed_admission_fenced` | possibly forwarded | The serving side's authority check fenced the call; the origin does not settle it as never sent on this code alone. |
| `fed_bad_call` | never sent | The request, operation name, or call framing was invalid. |
| `fed_bad_route` | never sent | The local route had no usable tool or management surface. |
| `fed_body_too_large` | possibly forwarded | A request exceeded a frame size limit, or a remote result exceeded the receiving side's cap. |
| `fed_busy` | never sent | A call could not enter a local queue in time, or the peer refused admission at capacity or during rotation. |
| `fed_cancelled` | possibly forwarded | The caller cancelled, but the module may already have received the request. |
| `fed_claim_mismatch` | possibly forwarded | The effect is already associated with a different claim. |
| `fed_claim_unsupported` | never sent | The route attribution was not accepted, or the call could not carry its claim. |
| `fed_deadline` | possibly forwarded | The deadline expired before a result could be delivered. |
| `fed_deferred_quota_full` | never sent | The peer refused a deferred attempt before admission because its quota was full. |
| `fed_dispatch_ambiguous` | possibly forwarded | Dispatch or recovery could not establish an outcome, or a replay omitted the result. |
| `fed_duplicate_effect` | never sent | The peer refused this invocation because its effect ID was already in use. |
| `fed_effects_unsupported` | never sent | The peer did not negotiate the ledger feature needed to send a change. |
| `fed_internal` | possibly forwarded | A local or remote processing failure occurred; this code does not identify the dispatch stage. |
| `fed_ledger_full` | never sent | The peer's execution ledger lacked capacity to admit the change. |
| `fed_limits_unsupported` | never sent | The peer did not advertise the required serving subscription cap. |
| `fed_mutability_stale` | never sent | The peer refused a call declared pure because the current operation requires ledgering. |
| `fed_not_authorized` | never sent | The local caller was not authorized to use the re-export. |
| `fed_not_deferrable` | never sent | The serving module did not allow deferred invocation of the requested operation. |
| `fed_not_exposed` | possibly forwarded | An exposure check refused the request; for watches this can happen after the module was asked to open the stream. |
| `fed_not_ready` | never sent | The serving side had not established the module's exposure settings. |
| `fed_not_sent` | never sent | Recovery proved that the module never received the change. |
| `fed_outcome_expired` | possibly forwarded | The serving ledger no longer retained the effect's outcome. |
| `fed_partition` | possibly forwarded | No usable session was available, or the session was lost before the outcome arrived. |
| `fed_payload_not_accepted` | never sent | The operation did not accept a framed payload. |
| `fed_payload_too_large` | never sent | The request payload exceeded the operation's advertised cap. |
| `fed_peer_away` | never sent | The peer was known but offline (§7.3). |
| `fed_seq_fenced` | possibly forwarded | The effect sequence was fenced and might belong to an earlier dispatch. |
| `fed_session_closed` | possibly forwarded | The serving session closed before a definite outcome was available. |
| `fed_shutdown` | possibly forwarded | The federation service shut down before a definite outcome was available. |
| `fed_subscription_ended` | possibly forwarded | A watch ended abnormally or its session was lost; `detail.reason` describes the end. |
| `fed_subscription_limit` | never sent | A watch could not reserve a slot or a subscription ID. |
| `fed_subscription_unsupported` | never sent | The session did not negotiate subscription support. |
| `fed_suspended` | possibly forwarded | Membership was suspended; a live change terminal with this code leaves settlement to recovery. |
| `fed_target_unavailable` | possibly forwarded | The serving target was unavailable or did not accept the request; this can be a watch module's refusal. |
| `fed_tombstoned` | never sent | The origin refused mutation admission because the peer had been removed. |
| `fed_unknown_module` | never sent | The requested module was not known or configured for exposure to this peer. |
| Other module-defined codes (§8.5) | module answer | The remote module returned its own error. An unrecognized code is not a retry signal. |

The `fed_` prefix is reserved for the federation layer: any `fed_*` code a
module emits is rewrapped as `executor_error` (§8.5, §8.9). A `fed_*` code on
the local `fed:` route is therefore always a federation-layer code, never the
module's own error code.

Some individual paths prove non-execution without a distinct local code. A
pre-send partition, a local request-size refusal, and certain internal failures
before enqueue can all prevent dispatch. A ledgered unary `fed_not_exposed`
or `fed_target_unavailable` terminal carries the zero-dispatch guarantee of
§8.8, unlike a watch refusal with the same code. Do not infer these subcases
from the human-readable message. The change ID, when included, is carried only
in the message text; a structured proof that a call was never sent would be a
later protocol addition.

See [local caller outcome examples](../test-vectors/local-caller-outcomes-v1/)
for sample local error bodies and their classes.

### 8.9 Subscriptions (r6.7, requires `subscribe-v1`)

A subscription lets an origin hold one of a serving module's watch operations (§7.1 `delivery`) open and receive a `notice` each time the data behind it changes, instead of polling. The serving side opens a held subscription on the module's local route and relays every notice the module sends, byte for byte, until the subscription ends. Everything here applies only to sessions where `subscribe-v1` was negotiated (§6); elsewhere the six types are §12 violations. The frames' bytes are pinned by the `fed-subscriptions-v1` vectors (§5.1).

What stays as it is: unary calls keep their admission, §8.7 permits, ledger, dedup and deadlines unchanged. A subscription holds no §8.7 execution permit, no `deadline_ms` and no §8.8 ledger row, and it changes nothing, so a retried `subscribe` simply opens a new stream and there is nothing to reconcile after a partition. Notices are opaque relay bytes (I3): the serving side interprets no payload, stores no notice and keeps no cursor; resuming from a cursor is the module's job, and the cursor travels inside the `subscribe` body.

Wire examples (headers; bodies opaque):

```
→ {"type":"subscribe","id":7,"module":"board","op":"board.watch"}
   body: the module's params verbatim, for example {"cursor":"c-41"}
← {"type":"open","id":7}
← {"type":"notice","id":7}
   body: the module's notice bytes, verbatim
→ {"type":"unsubscribe","id":7}
← {"type":"end","id":7,"reason":"unsubscribed"}

→ {"type":"subscribe","id":8,"module":"board","op":"board.watch"}
← {"type":"subscription_refused","id":8,"code":"fed_subscription_limit"}
```

**Directions.** Only the origin of a particular subscription sends its `subscribe` and `unsubscribe`; only its serving side sends `open`, `subscription_refused`, `notice` and `end`. Callosum can serve and originate subscriptions concurrently on the same session. Replies must name a live locally originated id and obey its open/terminal lifecycle; otherwise they are a §12 violation. The two directions have independent id spaces.

**Lifecycle (normative).** Every `subscribe` gets exactly one of:
- one `subscription_refused` (and never an `end`); or
- `open`, then zero or more `notice`s, then exactly one `end`, after which nothing more is sent for that id.

The one exception is a session that is gone: a closed session carries no frames, so its pending and open subscriptions end with no frame at all (see Ending). The first terminal trigger wins and fixes the outcome; later triggers for the same id do nothing.

**Local re-export origin (callosum).** A local management subscription on a re-exported watch query opens one `subscribe` on the current negotiated session. The method becomes the header's `op` and the local request's params become the body. Notices become local `StreamData` events with their bytes unchanged. The remote `open` has no separate local frame: the local module protocol opens a watch by holding its request. Local cancellation sends one `unsubscribe` and retains the pending slot until the peer's single refusal or `end`. Pending and open requests across all local re-export providers count against that session's peer-announced `max_subscriptions`; at the cap the local request is refused `fed_subscription_limit` before anything is sent. Watch operations are absent from re-export manifests when the peer omitted its serving cap. As a defence, a local watch attempt on such a session is refused `fed_limits_unsupported` without sending either `subscribe` or `bye`; a local request cannot close the session for a missing cap. A slow local reader cannot block the session reader: if its bounded 32-frame queue fills, callosum stops the session driver before any more bytes can be written rather than silently losing a notice.

The unary re-export bind/request authorization remains in force: a `fed:*:claustrum` route requires a daemon-attested `reserved:claustrum` opener, and a stale or unattributed route cannot dispatch. Receiving-side exposure, approved sharing sets, computer-only consumed-service policy and the never-federate ceiling apply to `subscribe` exactly as below. **Claims constraint:** the existing `subscribe` header has no `on_behalf_of`. Callosum therefore refuses a local watch with `fed_claim_unsupported` when its opener's scope derives an agent, worker, run or flow claim, or scope derivation fails; watches do not carry claims yet. Only claimless openers can subscribe, including `reserved:claustrum`. Request JSON cannot override route attribution.

The local terminal mapping is fixed:

| peer ending | local terminal |
|---|---|
| `completed`, `unsubscribed` | clean `StreamEnd` |
| `module_error` | Error with the peer's `code`, `message` and `detail` (already wrapped by the serving side as below) |
| `lagged`, `module_restarted`, `not_exposed`, `revoked`, `rotating`, `draining` | Error `fed_subscription_ended`, message `remote subscription ended`, detail `{"reason":<received reason>}` |
| unknown reason | the same `fed_subscription_ended` Error with the reason string unchanged; the unknown opaque body is not interpreted |
| session loss | the same Error with detail `{"reason":"session_closed"}` |

A `subscription_refused` becomes a local Error with its code unchanged. Callosum never resubscribes for a local caller, including after rotation or session loss: the caller decides when to reopen. The local shapes are pinned by `test-vectors/fed-reexport-watch-v1/`, generated through the production relay and the local module SDK.

**Ids.** The origin chooses the `id`. Within one session, every `subscribe` id MUST be greater than every earlier `subscribe` id on that session, refused ones included, so an id is never reused; a lower or equal id is a §12 violation. The receiver needs only one high-water mark per session plus its live set. Ids are scoped to the session: a successor session starts afresh. The serving side records the id before admission, so even a refused `subscribe` raises the mark.

**The request to the module (normative).** The `subscribe` body MUST be empty or exactly one §5.0 strict-JSON value; the serving side checks that and interprets nothing further. It then sends the module a held subscribe on the module's management surface whose request body is `{"method":<the header's op>,"params":<the subscribe body, spliced in verbatim>}`, with `{}` as params for an empty body. The method is always the header's exposure-checked `op`, so nothing in the body can select another operation (the §8.3 check-vs-use rule). A body that is not empty and not exactly one strict-JSON value is refused `fed_bad_call`.

**Admission (serving side, normative order).** The checks run in this order; the first that fails answers with `subscription_refused` carrying its code, and for every row but the last nothing reaches the module:

| # | check | refusal code |
|---|---|---|
| 1 | the peer is verified (the current authority, as for calls) | `fed_not_exposed` |
| 2 | the serving side's membership gate is open, no daemon drain is latched, no rotation drain (§3.5) is under way, and the session is not closing | `fed_target_unavailable` |
| 3 | the peer holds no sharing approval for `module` whose switches are not known yet (as for calls, §8.3); an `op` on the never-federate list skips this row and is refused at row 7 | `fed_target_unavailable` |
| 4 | `module` is configured for the peer | `fed_unknown_module` |
| 5 | a local catalog is held and lists the module | `fed_target_unavailable` |
| 6 | the peer's exposure is determinate | `fed_target_unavailable` |
| 7 | `op` is exposed to the peer on the operation axis (an org-grant exposure takes precedence over the static profile, and an empty grant denies everything) and is not on the never-federate list. A consumed service additionally requires static operation exposure, current roster class `computer`, and route harness `fed-computer:` (§8.4); the eight phone-only operations cannot be watched | `fed_not_exposed` |
| 8 | `op` is a watch operation (§7.1) | `fed_not_exposed` |
| 9 | the module's management concurrency is not `serial` (one held watch would take a serial module's only route credit) | `fed_not_exposed` |
| 10 | the body is valid (above) | `fed_bad_call` |
| 11 | the open-rate bucket had a token, the peer is under `max_subscriptions`, and the module's watch route is under its cap (Limits, below) | `fed_subscription_limit` |
| 12 | the watch route opens and the subscribe request is delivered to the module | `fed_target_unavailable` |

- `subscription_refused` carries only a code, never a body or message; a check-12 failure's cause is not relayed either.
- Check 12 passes once the module's local route has taken the subscribe request. The local protocol has no separate acceptance signal, so the serving side cannot wait for one: a module that refuses the subscription answers its held request with an Error frame, which arrives after `open` and ends the subscription `end {reason:"module_error"}` (Ending, below). Check 12 itself fails only when the route can't be opened or the request can't be sent.
- After the request is delivered, the serving side rechecks the peer's authority. If it changed in the meantime (the peer lost verification or the operation lost exposure), the serving side unsubscribes the module and answers `subscription_refused {code:"fed_not_exposed"}`, or `{code:"fed_target_unavailable"}` when the module's sharing is no longer known (row 3); no `open` is sent.
- `open` is sent only after the request was delivered and the recheck passed.
- Every refusal code above is proof that the subscription did not open. The codes come from an open set: a receiver keeps an unknown code (for example a later version's) as a string, never rejects it.

**Limits.** All three limits are kept per peer static key, across all of the peer's concurrent sessions (§3.5 allows two), and for the life of the serving process, so a reconnect resets none of them. Pending subscriptions (admitted, not yet `open`) count.
- **`max_subscriptions`** (§6, §13; default 16, range 1–64): the most live subscriptions the peer may hold. It is separate from `max_in_flight`, so held subscriptions never take capacity from calls.
- **Open rate:** a token bucket holding max(30, `max_subscriptions`) tokens that refills at 0.5 tokens per second (30 a minute). Every `subscribe` from a verified peer takes one token, whether or not it is admitted. The burst is never below `max_subscriptions`, so an origin that reopens all its subscriptions at once after a reconnect is never throttled by that.
- **Watch route cap.** Watches use a dedicated loopback route per (peer, module), never the route that peer's forwarded calls use (§8.4), so held watches can't take the route credits calls need. It carries the same `fed-<class>:<fingerprint>` harness stamp, and its bind-identity session is the peer's configured session with `#fed-watch` appended. Every held subscription takes one credit of the module's flow-control window: 1 for `serial`, 32 for `module_managed` and 1024 for `stateless_parallel`, by the module's management-surface concurrency (absent counts as `serial`). A route holds at most min(`max_subscriptions`, window − 4) live subscriptions, and at most 24 for a `module_managed` module, the watch lane the local daemon client keeps on such a route. So a `module_managed` module tops out at 24 at the largest `max_subscriptions`, and a `stateless_parallel` one at simply `max_subscriptions`. A subscription over the cap is refused `fed_subscription_limit` before anything is sent to the module. The route opens with the first admitted subscription and closes when its last one ends.

**Cancel.** `unsubscribe` closes a subscription:
- before its `open`, it is answered `subscription_refused {code:"fed_cancelled"}`: no `open`, no `end`;
- after `open`, the serving side unsubscribes the module and sends `end {reason:"unsubscribed"}`;
- for an id that already ended, was refused or never existed, it is ignored without a frame, because it can race the serving side's `end`.

Notices the serving side wrote before it read the `unsubscribe` may still arrive after it, before the `end`; none arrives after the `end`.

**Notices and flow control.** Each module notice becomes one `notice` frame carrying the module's bytes verbatim, in the module's order for that subscription. Notices of different subscriptions, and unary call traffic, interleave freely. A slow or stalled origin MUST NOT block a call terminal, another subscription, or the module; the serving side never thins a stream silently. Callosum meets this as follows:
- Each subscription has a relay queue of at most 32 notices or 256 KiB of notice bodies, whichever is reached first.
- Notices leave the relay queues through a per-session notice lane of 8 frames, filled round-robin over the subscriptions that have notices ready. The session writes a notice only when no other frame is waiting and none is part-written, so a call terminal, an `open` or an `end` has at most one already-started frame ahead of it, and reading inbound frames never waits for a notice slot.
- A notice that doesn't fit ends its subscription `lagged`: the relay queue is full, the single notice is over 256 KiB, or it is over the origin's `max_body_bytes`. A notice is never dropped on its own while its subscription lives; the origin resubscribes from its cursor.
- An origin that stops reading altogether hits the §9 stale-write deadline, and the session closes.
- Ordering: for `end {completed}` and `end {module_error}`, every notice the module sent before ending is written before the `end`; should that backlog stall while the session stays up, the subscription ends `lagged` instead (see Ending). For every other reason the subscription's remaining backlog is discarded as part of ending. In both cases no `notice` ever follows its subscription's `end`.

**Ending.** The serving side ends a subscription in a fixed order: it unsubscribes the module side first, which frees the route credit at once even while the origin isn't reading, and only then queues `end`. `end` does not use the notice lane. The known reasons (an open set: a receiver keeps an unknown reason, and its unparsed body, as is):

| reason | cause |
|---|---|
| `completed` | the module ended the stream (`StreamEnd`) |
| `module_error` | the module answered with an Error frame. The body is the module's error body, rewrapped like a call's error terminal (§8.5): a module code with the reserved `fed_` prefix becomes `executor_error` with the original in a serving-authored `detail`, and every other module error body relays with its values preserved (re-serialized, as in §8.5). A body over the origin's `max_body_bytes` is replaced by the serving-authored `fed_body_too_large` error body, so the frame stays a valid `module_error` end. |
| `unsubscribed` | the origin cancelled it |
| `lagged` | the relay queue overflowed, a single notice was too large (above), the module's own subscription channel ended the stream because the serving side fell behind it, or, after the module ended the stream, none of its remaining notices could be written for 240 s while the session stayed up (the backlog is then discarded; each notice written restarts the 240 s) |
| `module_restarted` | the module side was lost after `open`: the subscription was rejected when the serving side's daemon or module reconnected, the route was lost with no resubscribe, or the module side closed for any other reason. Also sent instead of `not_exposed` when the operation lost exposure because the module's sharing switches are no longer known (§8.3): the module left the serving side's local catalog or has not published its sharing declaration again, as during a restart. A transparent resubscribe that succeeds continues the subscription without a frame. |
| `not_exposed` | an authority or catalog change took exposure away: a profile reload, an org-grant reconcile, the operator turning a sharing switch off, a module's sharing declaration no longer including the operation, or a catalog change after which the operation is no longer a watch |
| `revoked` | the peer lost standing while its session stays up: it is no longer verified, its membership was softly downgraded so it admits no new work, or its device class changed |
| `rotating` | session key rotation (§3.5): every subscription ends before the rotation drain starts |
| `draining` | the serving side's daemon announced a drain |

- **Session gone.** When the session itself ends — transport close, staleness (§9), a §12 violation, a bye, the peer's tombstone or a hard membership fence, peer removal or a key change (§13) — its subscriptions end without any frame. The serving side still unsubscribes every module side. Nothing persists across sessions: the origin resubscribes on its next session, sending its cursor again.
- **Origin guidance (non-normative).** After `lagged`, `module_restarted` or a session loss, an origin SHOULD do one full read of the data before it resubscribes, rather than subscribing twice in a row.
- Subscriptions don't count as busy work: they hold no §8.7 permit, and they never hold a daemon drain or a rotation drain open.

**Audit and observability (serving side).** Following §8.4, the serving side appends an audit row when a subscription opens (`subscription_opened`), is refused (`subscription_refused`, with the code as its outcome) and ends (`subscription_ended`, with the reason as its outcome and the subscription's duration). The row's sequence number is the subscription `id`, and its tool name is the operation. `open` and `subscription_refused` reach the wire only after their row is written. Bodies are never recorded, and notices are neither logged nor audited. A subscription ended because its session is gone is recorded with the reason `session_closed`, which never appears on the wire. Callosum's health reports, per peer, the live subscription count and process-lifetime counts of `lagged` and `module_restarted` ends.

### 8.10 Share calls (r6.8, requires `share-v1`)

This section is the serving side's half of §3.7: how a computer admits, dispatches and records a `share_call` so that it runs at most once per (phone static key, `share_id`, serving-store epoch). Named limits are in §10.

**Body and exposure (§8.3).** An unframed `share_call` body, or a framed call's head, is parsed under §5.0 into the §8.3 management contract (`method`, `params`, flatten-map), and re-serialized. A framed body is rebuilt with the canonical head, its new big-endian length prefix and the payload unchanged. These canonical bytes are what the digest covers and what the module receives. A body under four bytes, a head length of zero, over the §8.1 head cap or past the body, or a bad head is answered `error fed_bad_call` before lookup, without `never_ran`. A call is allowed only when both of these hold, checked with the peer's authority refreshed for this call:
- `(module, method)` is listed in the expose profile of the peer under `share_operations`;
- the ordinary §8.3 operation-axis check passes for that peer: its effective exposure (an org-grant exposure takes precedence over the static profile), the never-federate list, and the module being configured for the peer (`fed_unknown_module` otherwise).

A failure is `fed_not_exposed` (or `fed_unknown_module`). The final authority fence runs again at dispatch. Share calls are dispatched exactly like the peer's ordinary management calls (§8.4: the `reserved:<fed-module>` principal and the `fed-<class>:<fingerprint>` harness stamp), so a share session can do nothing the peer's ordinary session can't. Existing consumed-service device-class and phone-only-operation restrictions (§8.4) still apply; other mutating operations reach only the device classes whose expose profile lists them.

Share sessions do not yet support org-bound transports: peers whose stored trust came from an organization grant (`OrgGrant` roster provenance), or whose policy requires an organization-authorized transport (the required org transport gate), are refused with `bye fed_share_unavailable` at the share hello and `fed_not_exposed` at call authorization.

**The record.** In the digest formula, `u64be` encodes a 64-bit big-endian unsigned integer. The serving side keeps one durable row per (peer static key, `share_id`), separate from the §8.8 ledger and outside its quotas. Each row holds a digest of the request (SHA-256 over `u64be(module byte length) || module UTF-8 || u64be(canonical body byte length) || canonical body`, including the re-framed canonical head and unchanged payload for a framed call), a state (`running`, `recorded`, `ambiguous` or `not_run`), an attempt number (1 on insert, plus 1 on each re-admission), the recorded outcome kind and body, a dispatch owner unique across process lifetimes, and its creation and settlement times. Per peer it also keeps a **prune boundary**, a UUIDv7 time that never decreases. A row is deleted only by pruning, and pruning advances the boundary in the same transaction. One process owns the store at a time. Every write to a `running` row is conditional on its owner **and** on `state = running`; a conditional write that changes no row is a failure, and its answer is `fed_dispatch_ambiguous`, never `never_ran` and never a module answer.

**Admission.** One transaction, bounded as a whole (waiting for the store and committing) by `SHARE_STORE_BOUND`; if the bound passes, the session closes and the call's outcome is unknown. In order:
1. **Epoch.** Read the store's epoch inside the transaction. If it differs from the epoch the share session is bound to (§3.7), answer nothing and close the session. Dispatch and settlement use the store handle bound at admission.
2. **Lookup** by (peer, `share_id`):
   - a row with a different digest, in any state: `error fed_share_id_conflict`. A different module, canonical head or payload conflicts; heads that canonicalize identically replay. This says nothing about whether the original ran;
   - `running`: if its owner is live in this process, `in_progress`; otherwise mark it `ambiguous` and answer `error fed_dispatch_ambiguous`;
   - `recorded`: replay the recorded kind and body;
   - `ambiguous`: `error fed_dispatch_ambiguous`;
   - `not_run`: re-admit it (continue at step 4, with the next attempt number and a new owner).

   Replays run nothing, so no row cap, later exposure change or later payload-declaration change refuses them. Wire body caps and session budgets still apply before lookup.
3. **Boundary and window**, only for an id with no row: an id whose UUIDv7 time is at or below the peer's prune boundary is answered `error fed_share_expired_id` (it may have run and been pruned); otherwise an id whose time is more than `SHARE_ID_WINDOW` from the serving clock, in either direction, is answered `error fed_share_clock` with `never_ran: true`. Because every admitted id was within the window of the serving clock, a phone cannot push the boundary forward.
4. **Authority, exposure and payload.** First apply the current membership, verification and consumed-service authority fences (§8.4's device-class and phone-only-operation restrictions). A fenced peer gets `fed_not_exposed` without learning whether a module is configured. After those fences pass, check, in order: module configured (`fed_unknown_module` otherwise), operation exposed as above (`fed_not_exposed` otherwise), then, for a framed call only, a valid payload declaration for the operation in the local catalog snapshot captured for this call before the admission transaction (`fed_payload_not_accepted` otherwise), then payload length at most its `max_bytes` (`fed_payload_too_large` otherwise). Both payload refusals always carry `never_ran: true`: only no row or `not_run` reaches this step. The final authority fence at dispatch remains mandatory.
5. **Caps.** Every row of the peer, in any state, counts against `SHARE_ROWS_MAX`, and nothing is ever evicted to make room. The call also needs an execution permit from the peer's §8.7 budget, taken in one atomic step and only if, afterwards, at least one permit is still free for ordinary calls **and** fewer than `SHARE_PERMITS_MAX` share calls of that peer hold permits. This sublimit counts live permits, never `running` rows, so a stranded row blocks nothing. Permits already held are kept when the budget shrinks, as in §8.7. A peer whose budget is below 2 cannot run share calls at all. Any failure here is `fed_busy`.
6. **Insert or update** the row to `running` with the digest, attempt number and new owner, register the owner as live, then commit.

A refusal at steps 4 or 5 carries `never_ran: true` exactly when the lookup found no row or a `not_run` row: both mean no attempt of the id ever ran, and the same transaction decided it. After any store error before or during the commit, the owner deregisters and ends without dispatching, and the session closes: the phone can't tell whether the commit landed, so the call is unknown. A row that did land is later found with no live owner and becomes `ambiguous`.

**Dispatch.** A framed share dispatch uses `FLAG_BINARY`, exactly as an ordinary framed management call (§8.3). The dispatch bound `SHARE_DISPATCH_BOUND` starts at the admission commit and covers the final authority fence, route setup and the module call. One owner holds the row and decides between the module's terminal and the bound; any later write fails its owner-and-state condition and does nothing.
- **Definitive non-dispatch** requires proof for the whole call. A failed final fence or a drain or shutdown before dispatch sends nothing. Once dispatch is attempted, only the SDK's whole-call proof that no attempt reached the module (`NotDispatched`, as in §8.8) permits `not_run`. `Unavailable`, `Internal` and every other failure without that proof are ambiguous, even if route setup failed; a partial body write is ambiguous. The row becomes `not_run` (owner-conditional) and the answer is the matching code (`fed_not_exposed`, `fed_target_unavailable` or `fed_busy`), with `never_ran: true` when no earlier attempt of the id ran. If that write fails, the row stays `running` and the answer is `fed_dispatch_ambiguous`.
- Anything after the first request byte is ambiguous: when the bound passes, the serving side sends the module a CANCEL, the row becomes `ambiguous`, and the answer is `fed_dispatch_ambiguous`. A dispatch that dies leaves its row `running` with no live owner, which the next lookup or the boot sweep makes `ambiguous`.
- The permit and the process drain count are released exactly once on every path.

**Settlement.** The module's terminal is recorded and committed, owner-conditional, **before** its `share_result` is sent.
- A module error whose `code` starts with `fed_` is rewrapped under §8.5 before it is recorded, so a module can't forge a federation refusal.
- A terminal body larger than `SHARE_RESULT_BODY_MAX` is recorded as `error fed_share_outcome_withheld`: the module ran, and its answer isn't available.
- If the record can't be written, the serving side tries to mark the row `ambiguous` and answers `fed_dispatch_ambiguous`. It never sends an unrecorded terminal and never dispatches again. A settlement or `ambiguous` write that can't commit within `SHARE_STORE_BOUND` is abandoned, leaving the row `running` with no live owner, which reads as ambiguous.

**Restart.** At boot, every `running` row, framed or not, becomes `ambiguous`. Until the sweep succeeds the computer omits both `share-v1` and `share-v2` and answers share hellos with `bye {code:"fed_share_unavailable"}`. It retries a failed sweep every `SHARE_SWEEP_RETRY`. After success it advertises `share-v1` and serves v1 even if the local catalog has not loaded. It adds `share-v2` only once the catalog has loaded. A gate opening after the hello does not upgrade that session.

**Retention.**
- A row that is not `running` is kept at least `SHARE_ROW_RETENTION` after it was created. A `running` row is never pruned.
- Pruning runs in bounded batches. Each batch, in one transaction, deletes rows past retention and raises the peer's prune boundary to the largest UUIDv7 time among them, so a pruned id is still refused even if the serving clock later steps back.
- A recorded body is dropped `SHARE_BODY_RETENTION` after settlement, past the phone's `SHARE_RESEND_HORIZON`. The row keeps its state, and a later replay of a `recorded` row without its body answers `error fed_share_outcome_withheld`.
- Removing a peer and re-pairing it under the same key keeps its rows and boundary.

**Drain.** A process drain stops new share admissions the moment it starts. A share call between admission and settlement counts in the process drain. Share calls never count in an ordinary session's rotation drain (§3.5).

**Audit (§8.4).** Each attempt appends `allowed` at admission and `settled` at settlement; refusals append `refused` as for calls. The row's incarnation is the full `share_id` and its sequence number is the attempt number, so neither two ids from the same millisecond nor two attempts of one id collide.

**Answer codes.** What each code a `share_result` can carry means, and when the serving side sets `never_ran` on it:

| code | meaning | `never_ran: true` |
|---|---|---|
| `fed_share_clock` | the id's time is outside `SHARE_ID_WINDOW` | always |
| `fed_not_exposed`, `fed_unknown_module` | exposure refused (step 4, or the dispatch fence) | when no attempt ran |
| `fed_busy` | a cap refused it (step 5), or a drain came first | when no attempt ran |
| `fed_target_unavailable` | dispatch carries the SDK's whole-call non-dispatch proof | when no attempt ran |
| `fed_payload_not_accepted` | framed operation lacks a valid current payload declaration (step 4) | always |
| `fed_payload_too_large` | payload exceeds the current operation limit (step 4) | always |
| `fed_bad_call` | invalid framing or management head/body; decided before the record is read | never |
| `fed_share_expired_id` | the id is at or below the prune boundary: it may have run | never |
| `fed_share_id_conflict` | the id already names a different request | never |
| `fed_dispatch_ambiguous` | the outcome cannot be proven | never |
| `fed_share_outcome_withheld` | the module ran; its answer isn't available | never |

### 8.11 Agent claims (`on-behalf-v1` amendment)

On a negotiated session only, a `call` header MAY carry `on_behalf_of`.
Its decode-time schema is a strict JSON object with **any members**: strict
JSON still applies, but unknown kinds, unknown members and malformed claim
contents are admission errors, not session-closing decode errors. A non-object
is a header-schema violation. `subscribe` and share headers remain closed and
carry no claims. A claim on a session without `on-behalf-v1` is a §12 violation.

| `kind` | Identity fields | Types |
|---|---|---|
| `agent` | `agent_id` | 1–256 printable non-space ASCII bytes |
| `worker` | `owner_module_id`, `worker_ref`, optional `on_behalf_of` | subc module id; exactly 64 lowercase hex; opaque token as above |
| `run` | `agent_id` | opaque token as above |
| `flow` | `flow_id`, `flow_version`, `flow_install_id`, `flow_code_hash` | opaque token; JSON integer 1..2^53−1; opaque token; exactly 64 lowercase hex |

A claim has no other identity fields except the negotiated additions in §8.12.
Equality is field by field on these
canonical forms, including absent versus present claims. Optional `agent_name`
(agent, run, or a worker with `on_behalf_of`) and `flow_name` (flow) are display
only: 1–80 characters, with the same plain-text rule as a federated peer name.
An invalid display name is dropped, never the call. Names are not equality,
ledger metadata, claim scope keys, grant keys, or consent subjects. The receiving
provider's federated scope stamp carries valid names as display metadata.
Consent subject identity is
(peer fingerprint, pairing id, peer class, claim identity). A paired `app` is
stamped as `app` in the federated scope, using the same verified roster entry as
its `fed-app:` harness, never as `phone` or `computer`. A worker subject is
its owner module plus worker ref, not its display-only `on_behalf_of`.
Run claims never exercise delegated agent authority or match standing grants.

The origin derives claims only from the daemon's fixed route scope stamp, in
this order: no scope or unauthorized owner means no claim; a flow id requires
all four flow fields; a run id requires agent id or on-behalf-of agent; a worker
uses its reserved owner module and the lowercase SHA-256 of owner module, a
zero byte, and the full scope ref; a delegating head requires agent id. Every
other authorized stamp is refused locally with `fed_claim_unsupported`, before
admission or effect-id minting. Worker attribution is optional and never lends
the named agent's authority. Scope claims are keyed by full route handle, not
reusable channel. Display names are looked up from local records, filtered with
`display_safe`, cut to 80 characters, and omitted if unknown or lookup fails.
Every re-export declares `scope-on-behalf-of/v1`, `flow-scopes/v1`,
`flow-identity-scopes/v1`, `agent-run-scopes/v1`, and `scope-workdir/v1`.
The last declaration lets the daemon provide project facts in the stamp; worker
runs remain unsupported.

A negotiated sender transmits the derived claim. Toward an older receiver,
agent and worker calls are sent claimless, unchanged; flow and run calls are
refused locally with `fed_claim_unsupported`. An unrepresentable claim is never
truncated or silently stripped on a negotiated session.

Receiver order is normative:

1. Decode `deferred`, when present on a `call`, as any strict JSON value; its
   type never causes a header decode failure.
2. Enforce the negotiated-feature rules: `on_behalf_of` without `on-behalf-v1`,
   or any `deferred` member without `deferred-v1`, is a §12 protocol violation.
3. Read the ledger, floor and fence in §8.8 order, before checking a new claim
   or deferred marker.
   Claim identity is immutable metadata on every durable row, never part of its
   effect key. For an existing admitted, recorded or not-dispatched row, compare
   the incoming claim before any replay: mismatch answers `fed_claim_mismatch`
   without changing the row; match keeps ordinary replay/fence behavior. A miss
   still obeys the expired floor and mutating high-water fence, and is not proof
   of non-execution. Both pure in-flight entries and the settled ring retain
   claim identity: mismatches answer `fed_claim_mismatch`, including a mutating
   collision with a pure entry. A fresh pure call remains exempt from the
   mutating high-water fence, so pure seq N may follow mutating seq N+1.
   An existing effect is answered here; none of the new-call checks below runs
   or replaces a replay with a not-sent refusal.
4. For a new call only, refuse malformed/unknown claims, **any claim from a
   non-`computer` peer**, a `deferred` value other than `true`, or
   `deferred:true` without `on_behalf_of`, with `fed_bad_call` before admission.
   The session lives.
5. Apply §8.3 body, exposure, payload and mutability checks. An operation's
   deferrability is revealed only after these checks pass.
6. For a deferred call only, check the live provider registry: a registered
   provider must declare `scope-federated/v1` and
   `operation_deferral["tool:<name>"|"management:<name>"]` equal to `true` for
   the requested surface and operation. Otherwise refuse `fed_not_deferrable`;
   an unregistered provider (for example, while restarting) instead gets
   `fed_busy`. Both answers precede placement and admission and write no row.
   A provider that passes necessarily supports the claim, so a downgraded
   provider never reaches `fed_claim_unsupported` for a deferred call.
7. A flow/run claim to a provider not declaring `scope-federated/v1` is refused
   `fed_claim_unsupported`, with no ledger row or claim-budget spend. Agent and
   worker claims to such a provider use legacy claimless provider behavior.
   Declarations come from local `catalog.list` `capabilities.provides`. The daemon
   also refuses a flow/run bind if the target loses the declaration meanwhile.
8. Find/create the claim scope and install a carrier naming the provider's
   daemon-verified principal, permitting it to open onward routes under this
   scope to Cingulate only, before dispatch. Any placement failure answers `fed_busy`, never falling back
   to the base scope. A deferred call uses its own claim scope with
   `stamp_required:true` in its `FederatedAttributes`, before any legacy
   unstamped-provider path. If the provider loses `scope-federated/v1` before
   bind, the daemon refuses `federated_stamp_required` instead of stripping the
   stamp; after admission this follows §8.8's durable `not_dispatched` path,
   not a rowless refusal. A placement failure takes no permit, writes no row
   and changes neither quota. Claim scopes are children of the pairing's base,
   use fresh random refs, persist while idle, and end in the same apply whenever that base
   ends or re-epochs. Routes close after 60 seconds idle; scopes do not.
9. Only now, for a mutation, check the main quota, then the deferred sub-quota
   when applicable, acquire the §8.7 permit and write the admitted row; then
   dispatch. A deferred row reserves 1 MiB in both quotas (§8.8).
   `fed_ledger_full` takes precedence over `fed_deferred_quota_full` when both
   quotas are full. Pure calls skip ledger admission and quotas but still need
   the execution permit. No execution permit is held across placement.

Claim scopes per peer are capped at min(`max_in_flight`,64), with idle LRU
scope eviction; creation is capped at 60 per peer/hour and 600 per stack/hour.
The stack cap is 2,048 live federated scopes, with stack-wide idle LRU eviction.
Route credits count idle, binding and draining routes on both surfaces: 256 per
peer and 4,096 per stack; an idle LRU route is closed at capacity, and a credit
is released only after closure. Call windows remain separate per (peer, module,
surface): each sums over base and claim routes and retains that surface's
single-route window. Management watches keep their separate §8.9 route and
subscription caps, not the management call window. Exhaustion refuses
`fed_busy` before admission. A claim slot with calls, pending binds or draining
routes is not evictable.

`fed_claim_unsupported` is not-sent-class; `fed_claim_mismatch` is ambiguous-class
(§8.8). Older origins classify either unknown `fed_` code as ambiguous. Origins
need no claim column in `send_log`: they never resend a call frame, and recovery
asks only `effect_status`.

The mismatch conformance case is a peer resending an executed seq with a
different claim: it answers `fed_claim_mismatch`, keeps the recorded outcome,
and never reports not sent. It is not an origin lost-reply recovery path,
because callosum origins do not resend call frames.

### 8.12 Call origin facts (`call-origin-v1` amendment)

A `call` on a negotiated session may carry `origin`, a closed object:

```json
{"principal":"reserved:scope-origin","project":{"project_id":"project-1","root_key":{"kind":"remote","key":"team/repo"}}}
```

- `principal` is required: `"direct"` or `"reserved:<module id>"`, where
  `<module id>` passes subc's module-id validator.
- `project` is optional. It is the closed subc `FederatedProject` object:
  `project_id` is an opaque token (1–256 printable non-space ASCII bytes), and
  `root_key` is a closed object with `kind` (`"remote"` or `"label"`) and `key`
  (1–128 printable non-space ASCII bytes). Both members of each object are
  required. A filesystem path is never sent; receivers resolve the portable
  pair through their own project registry.
- A `run` claim may include `run_id`, validated by subc's `validate_run_id`.
  A `flow` claim may include its owning `agent_id`, using the §8.11 agent token
  rule. Both are 1–256 printable non-space ASCII bytes and count as identity.
  Optional members are omitted, never `null`.

The origin uses only the daemon's fixed bind principal and scope stamp, never
the caller's bind identity or arguments. A verified reserved module or direct
principal supplies `principal` even without a scope; an absent or unverified
principal supplies no `origin`. The project is included only when both project
keys are stamped. A run contributes its stamped `run_id`; a flow contributes
its stamped `agent_id` if present. A newly submitted deferred call captures
these same facts at submission; an older queued item never reconstructs missing
facts. The existing local refusal rules remain in force. Without
`call-origin-v1`, the sender uses the old wire shape: no `origin`, and no new
members on run or flow claims. Watches carry no `origin` in v1; `subscribe`
and share headers remain closed.

The header decoder preserves any strict JSON value for `origin`, including
`null`. At step 3 of §8.11, replay compares both the canonical claim and the
origin facts against the original call, including absence versus presence;
a difference answers `fed_claim_mismatch` without changing the recorded
outcome. At step 4, malformed `origin` or claim additions, their presence
without `call-origin-v1`, or `origin` on a call from any non-computer peer
answer `fed_bad_call`. These refusals do not close the session.

A receiving provider that declares `scope-federated/v1` sees the principal
and project as `FederatedAttributes.origin_principal` and `.project`, and
the new run/flow members in `.remote_claim`. The paired computer's stable
`peer_box_id` comes only from the local pairing record's bound machine id,
never from `hello`. A daemon that advertises `scope-federated/v2` can receive
that id in both base and child scopes, even without a negotiated wire feature;
the id is absent for other peer classes or if no id was bound at pairing.
Without daemon v2 support, the receiver uses the old federated stamp shape.

The scope identity includes both the canonical claim and the origin facts, so
changing either selects a different child scope. An origin without a claim
also uses a child scope. Calls with neither use the device base scope. Origin
and claim scopes share the same limits, eviction, and carrier rules (§8.11).

## 9. Keepalive and partition

- Each side sends `keepalive` when it has sent nothing for its own advertised `keepalive_interval_ms` (default 15 000). Keepalives ride **inside** the Noise channel — encrypted, indistinguishable from data on the wire; there is no plaintext ping at any layer.
- **The staleness clock counts ANY completed authenticated inbound frame** (fed-frame fully assembled, or a whole Noise transport message for a partially assembled fed-frame that is making progress within its assembly budget) — a busy session never expires. Staleness window per direction = `3 × peer's advertised keepalive_interval_ms` (§6 range-checks the interval, so the window is bounded to [3 s, 180 s]).
- **Assembly budget (authenticated slow-loris):** a fed-frame, once its first bytes arrive, MUST complete within 60 s, and a peer's total buffered incomplete-frame bytes are capped at `max_body_bytes + 64 KiB + 8` (one maximal frame). Exceeding either is a protocol violation — dripping one byte per keepalive interval holds a buffer open forever otherwise, with the staleness clock happily reset by the drip.
- **Overdue adjudication.** When the receiver first observes that the staleness window has passed, it does not close at once: it may finish reading at most one outer record already in flight, within a 50 ms grace measured from that first observation. Only a record that completes and authenticates inside the grace with non-empty plaintext renews the window, from its authentication time. Readiness, EOF, partial or unauthenticated bytes, and empty records never do. Otherwise the session closes as stale. This tolerates a receiver that was briefly not scheduled while the peer's traffic sat unread; it does not lengthen the window for a silent peer.
- On staleness expiry, the local reaper is the **authoritative partition classifier** (design §6.2):
  1. Mark the peer partitioned; close the Noise session + TCP.
  2. **Origin duties:** close every loopback **provider** connection for that peer (`fed:<fp>:*`) — subc's connection-granular cleanup delivers deterministic route-GOODBYE to every local consumer. For a NON-ledgered outbound effect, terminate the local call as outcome-unknown. For a LEDGERED outbound effect, terminate only the LOCAL-CONSUMER/wire arm (`fed_partition`, effect id attached) — the durable `intent`/`sent` row MUST remain UNSETTLED (`unknown`), the confirmed watermark MUST NOT advance, and §8.8 recovery reconciliation remains the sole durable settler. "Fail the effect" here means the consumer arm, never a durable ledger settlement.
     For a verified `computer` peer, §7.3 supersedes provider teardown: re-exports remain registered as away after reconnect grace, and new calls return `fed_peer_away`.
  3. **Serving duties:** for NON-ledgered in-flight inbound effects, send loopback CANCEL, close the peer's loopback consumer routes, drop (effect↔corr) state. **Ledgered dispatches are NOT cancelled by session loss (r6):** session teardown detaches wire delivery only — a live ledgered dispatch keeps running to its module terminal or `ledger_dispatch_max` bound, its outcome row is persisted as normal (a later `effect_status` serves the truth), and it retains its §8.7 execution permit until that resolution. The (effect↔corr) mapping for those dispatches survives the session.
  4. If this side is the dialer: begin redial backoff (§2.1). On reconnect, hello + full catalog snapshots re-establish everything; unsettled ledgered effects resolve via §8.8 recovery reconciliation.
- `bye` (`{"type":"bye","code":…,"message":…}`) is the graceful variant: receiver stops sending new calls, in-flight effects settle or fail with `fed_shutdown`, then teardown as above without the staleness wait. **Exception:** `fed_rekey` and `fed_rekey_needed` follow §3.5 rotation instead: they do not fail in-flight effects with `fed_shutdown`, run the teardown above, close loopback provider connections, or emit route GOODBYE. A pure serving dispatch still running at rotation close is not cancelled and sends no loopback CANCEL on session end; without a wire to write to, it holds its §8.7 permit until its own terminal or `deadline_ms`.
- Terminal revocation codes identify their subject and MUST NOT be conflated:
  - `fed_tombstoned` means the **recipient** peer was revoked/tombstoned. The sender emits it when that remote peer's tombstone becomes authoritative, after synchronously closing new origin and serving admission.
  - `fed_local_membership_fenced` means the **sender's** own organization membership was hard-fenced (for example, because it was compromised). The recipient is healthy; the sender emits this code after synchronously closing new origin and serving admission.

## 10. Limits and DoS posture (consolidated)

| bound | default | where |
|---|---|---|
| outer record len | ≤ 65 535 hard | protocol constant |
| fed-frame header | ≤ 65 536 hard | protocol constant |
| fed-frame body | 16 MiB, profile knob, per-direction via hello | negotiated |
| `catalog` frame body (r6) | min(negotiated body cap, 1 MiB), enforced pre-buffer | protocol constant (§5, §7.2) |
| serving execution permits per peer (r6) | 64, profile knob, via hello — held through ledgered post-advisory dispatch | negotiated (§8.7) |
| re-exported modules per peer (r6) | ≤ 64 surviving | protocol constant (§7.2 Class A) |
| tools / operations per re-exported module (r6) | ≤ 256 / ≤ 256 surviving | protocol constant (§7.2 Class A) |
| catalog processing concurrency per peer (r6) | 1 body assembled/parsed at a time | receiver (§7.2) |
| catalog processing bytes process-wide (r6) | documented bound across all peers; excess backpressured | receiver-local (§7.2 Class B) |
| aggregate re-exported modules across peers (r6) | receiver-local budget; incumbents preserved | receiver-local (§7.2 Class B) |
| handshake timeout | 10 s | constant |
| first-record (preface) timeout | 3 s from accept to the connection's first 32 bytes; dialers send msg1 as soon as the TCP connect completes, so this closes only silent or trickling connections, unanswered | responder |
| msg1 rate limit | 6/min, burst 12 per source (an IPv4 address, or an IPv6 /64; an IPv4-mapped IPv6 address is its IPv4 address) | responder |
| concurrent half-open handshakes | 32 global | responder |
| concurrent half-open handshakes per source | 5, same source keying, checked before the global cap | responder |
| sources tracked for the per-source limits | 4096, of which at most 64 IPv6 /64s from one /48; at the cap a new source is refused unless an idle source with a full msg1 bucket can be forgotten | responder |
| established sessions per peer key | 2 (simultaneous dial or a successor arriving while a rotation-byed session closes; the byed session is not established; a share session never counts, §3.5) | both |
| pre-auth memory | 1 outer-record buffer per half-open conn | responder |
| fed-frame assembly timeout | 60 s per frame | both |
| buffered incomplete-frame bytes per peer | max_body_bytes + 64 KiB + 8 | both |
| settled-effect dedup ring per peer | 4096 entries, in-memory | serving |
| deadline_ms | ≤ 3 600 000 | serving |
| framed call head (r6.9) | 1 – 65 536 bytes | protocol constant (§8.1) |
| declared payload `max_bytes` per operation (r6.9) | 1 – 8 388 608 (8 MiB); the whole frame is still bounded by the receiver's `max_body_bytes` (default 16 MiB) | module manifest, checked by the daemon and the serving side (§7.1, §8.3) |
| session rekey | 2^32 sent msgs per side or 24 h age | message trigger: either side (responder signals `fed_rekey_needed`); age trigger: dialer only |
| rotation drain deadline from trigger | `ledger_dispatch_max_ms + DRAIN_SETTLE_BUDGET_MS` (1 s) | both (§3.5) |
| live subscriptions per peer (r6.7) | 16, range 1–64, profile knob, announced in hello; pending ones count | serving (§8.9) |
| subscription open rate per peer (r6.7) | bucket of max(30, `max_subscriptions`) tokens, refilling 0.5/s; one token per `subscribe` | serving (§8.9) |
| live subscriptions per (peer, module) watch route (r6.7) | min(`max_subscriptions`, window − 4), and at most 24 for `module_managed`; `serial` modules refused | serving (§8.9) |
| relay queue per subscription (r6.7) | 32 notices or 256 KiB; overflow ends it `lagged` | serving (§8.9) |
| notice frames waiting to be written per session (r6.7) | 8, written only when no other frame waits | serving (§8.9) |

**Share-session limits (r6.8).** These are the only place their values are written; §3.7 and §8.10 refer to them by name.

| name | value | what it bounds | where |
|---|---|---|---|
| `SHARE_CALL_BODY_MAX` | 65 536 bytes, and never more than the announced `max_body_bytes` | an unframed `share_call` body, checked at the declared length (§5) | protocol constant |
| `SHARE_FRAMED_BODY_MAX` | 4 + 65 536 + 8 388 608 = 8 454 148 bytes, and never more than the announced `max_body_bytes` | a v2 framed `share_call` body, checked at the declared length | protocol constant |
| `SHARE_V2_CALLS_MAX` | 64 | all received `share_call`s per v2 session, replays and refusals included | protocol constant |
| `SHARE_V2_BYTES_MAX` | 88 080 384 bytes (84 MiB) | sum of declared `share_call` body lengths per v2 session | protocol constant |
| `SHARE_V2_LIFETIME` | 300 s from `share_ready` | a v2 session's life | serving (§3.7) |
| `SHARE_PEER_BYTES_MAX` | 4 × `SHARE_FRAMED_BODY_MAX` = 33 816 592 bytes | framed bodies reserve twice their declared length for raw and canonical copies, across a peer's sessions and detached calls; unframed bodies bypass this pool | serving (§3.7) |
| `SHARE_RESULT_BODY_MAX` | 4 096 bytes (the smallest legal `max_body_bytes`) | a `share_result` body, and a recorded outcome body | protocol constant |
| `SHARE_CALLS_MAX` | 8 | `share_call`s per v1 share session, one outstanding at a time | protocol constant |
| `SHARE_LIFETIME` | 60 s from `share_ready` | a v1 share session's life | serving (§3.7) |
| `SHARE_ID_WINDOW` | 1 h, either direction | how far a new id's time may sit from the serving clock | serving (§8.10) |
| `SHARE_STORE_BOUND` | 10 s | one admission transaction; one settlement or `ambiguous` write | serving (§8.10) |
| `SHARE_DISPATCH_BOUND` | 30 s from the admission commit | one share call's dispatch | serving (§8.10) |
| `SHARE_PERMITS_MAX` | 2 live permits per peer, and never the peer's last free §8.7 permit | concurrent share calls per peer | serving (§8.10) |
| `SHARE_ROWS_MAX` | 16 384 rows per peer, every state counted | the once-only record | serving (§8.10) |
| `SHARE_ROW_RETENTION` | at least 50 h after creation | how long a settled row is kept | serving (§8.10) |
| `SHARE_RESEND_HORIZON` | 24 h after marking the share id | the phone never resends the id or keeps its payload beyond this horizon; 1 h shorter than `SHARE_BODY_RETENTION` (25 h) to cover clock skew | phone (§8.10) |
| `SHARE_BODY_RETENTION` | 25 h after settlement | how long a recorded body is kept | serving (§8.10) |
| `SHARE_SWEEP_RETRY` | 60 s | retry interval of a failed boot sweep | serving (§8.10) |
| `SHARE_ACCEPT_QUEUE` | 4 authenticated connections per peer (SHOULD, at least) | room for a share dial beside an app redial and a rotation successor | serving (§3.7) |
| share sessions per peer key | 1; the newest replaces the older (`fed_share_replaced`) | the share slot | serving (§3.7) |

**Leaf bridge limits (r6.13).** These are the only place their values are written; §3.9 refers to them by name.

| name | value | what it bounds | where |
|---|---|---|---|
| `BRIDGES_PER_PEER_MAX` | 2 | bridges the hub computer carries for one peer at once; one more gets `fed_busy` | hub computer (§3.9) |
| remote-pairing active windows | 1 per (C, T) and 1 per D key on T | a second open gets `fed_pairing_busy` | T (§3.10) |
| remote-pairing window lifetime | 120 s from open | includes dialing and both decisions | T (§3.10) |
| remote-pairing provisional hold | 10 s from accept, at most one hold per local window or start | release if no authenticated commit | D and T (§3.10) |
| remote-pairing hourly opens | 5 successful opens per C key on T per rolling 3600 s | counted across restarts; exclude crossed-leg failures; further opens get `fed_pairing_busy` | T (§3.10) |
| remote-pairing status receipts | 24 h from attempt end | retained across restart, not resumable | T (§3.10) |
| remote-pairing status interval | 1 authenticated request per D key per 60 s | charged after handshake, even on a lookup miss | T (§3.10) |
| remote-pairing status concurrency | 1 session per D key | excess gets zero bytes before message 2 | T (§3.10) |
| remote-pairing status first request | 5 s after handshake | close on timeout | T (§3.10) |
| remote-pairing T-initiated relay delay | 3 s after open | start only if no direct message 1 authenticated | T (§3.10) |
| remote-pairing D↔T header | 1024 bytes; up to 16 KiB only for the optional phone attestation | body length always zero | D and T (§3.10) |
| remote-pairing confirmer name | 80 Unicode scalar values | display-safe only | D and T (§3.10) |
| `BRIDGE_FIRST_BYTES_WAIT` | 15 s after `bridge_ready` | the first record carrying leaf bytes | hub computer (§3.9) |
| `BRIDGE_LEAF_CONNECT` | 5 s after the leaf's first bytes | the hub computer's TCP connect to its leaf port | hub computer (§3.9) |
| `BRIDGE_READY_WAIT` | 10 s after the hellos | how long the bridging computer waits for `bridge_ready` | bridging computer (§3.9) |
| `BRIDGE_REQUEST_TTL` | 30 s after sending | how long a `bridge_request` can be answered by a bridge | bridging computer (§3.9) |
| `BRIDGE_ACCEPT_WINDOW` | 10 s after `bridge_ready` | how long the loopback listener waits for its one connection | bridging computer (§3.9) |
| `BRIDGE_WRITE_STALL` | 30 s | how long one pending write in either direction may make no progress before the bridge closes | both (§3.9) |
| bridge buffering | one Noise record (at most 65 519 bytes) each way | memory per bridge; reads wait for the other side's writes | both (§3.9) |

`SHARE_ROWS_MAX` with `SHARE_ROW_RETENTION` sustains about 5.5 new ids a minute per phone and computer indefinitely, and much larger bursts. With bodies capped at `SHARE_RESULT_BODY_MAX` and kept `SHARE_BODY_RETENTION`, a hostile paired phone that fills the record costs at most about 64 MiB of bodies for that peer.

Post-auth resource protection is primarily per-peer and typed (`fed_busy`, `fed_body_too_large`, `fed_subscription_limit`, catalog Class-A violations); a receiver-local aggregate layer (cross-peer re-export budget, process-wide catalog-parse bound — §7.2 Class B) sits above it and refuses locally WITHOUT attributing a peer protocol violation. Pre-auth protection is silent (I2).

## 11. Cross-version discipline

- **Outer** (framing, Noise pattern, prologue): breaking change = new prologue string (`subc-fed/2`); old and new cannot complete a handshake, failing closed and early.
- **Inner:** additive-only in ENCODING. New header fields on existing types → ignored by old peers. New types → gated by a `features` entry, so a peer never receives a type it didn't advertise support for; the ignore-unknown-types rule is the backstop, not the mechanism. Breaking body reshape = new type name, never an in-place change. **One declared exception (r6):** the §7.2 Class-A catalog validation tightening is the sole v1 safety exception to additive-only — the encoding is unchanged, but a formerly-legal (r3–r5) catalog that exceeds an r6 Class-A cap is now filtered or rejected as specified in §7.2 (the operations cap drops a module; the daemon-protection caps reject the snapshot). Interoperability with an r3–r5 sender is therefore CONDITIONAL on its catalogs satisfying the r6 Class-A limits (real catalogs are KiB-scale, so this bites only a degenerate sender). This is a deliberate resource-safety incompatibility, not an accidental reshape.
- A QR pairing session (§3.6) is not an ordinary session: it negotiates nothing, carries only the computer's single result frame, and is strict about unknown fields. Pairing vocabulary evolves by QR version, not by `hello` feature.
- `share-v2` adds one closed-header member, `share_call.framed: true`, and replaces only the share session's call, byte and lifetime limits. Both hellos MUST list it; neither an ordinary `framed-calls-v1` negotiation nor a later restart gate enables it. A fallback v1 session retains its original wire and limits. The published share-v1 vectors are unchanged.
- r6.13 adds leaf bridges as a computer-only feature, `leaf-bridge-v1`, with one new `session_kind` value, one optional hello field (`bridge_id`) and three closed types. A peer that does not list the feature sees nothing new: it never receives a bridge hello or a bridge frame, and it would refuse an unknown `session_kind` with `fed_limits_unsupported`. Bridge vocabulary evolves by a new feature.
- r6.14 gates the remote pairing control frames on `remote-pair-v1`. The two D↔T purposes are separate Noise prologues, not hello session kinds. The optional local confirm-permission answer changes no §3.8 wire bytes.
- r6.8 adds share sessions as a feature, `share-v1`, with one optional hello field (`session_kind`) and three new types that are legal only on a share session. A peer that never sends `session_kind` sees nothing new. Like the subscription headers, the share headers are closed (§5.1), and on a share session even an unknown type is a violation, so share vocabulary evolves by a new feature. Error codes stay an open set: a phone keeps an unknown `fed_` code and treats it as unknown unless it carries `never_ran`.
- r6.7 adds subscriptions as a feature, `subscribe-v1`, with six new types and no change to any existing message; a peer that doesn't negotiate it sees nothing new. The six subscription headers are closed (§5.1), so subscription vocabulary evolves by a new feature, not by additive header fields. Their open values — refusal `code` and end `reason` — are the exception: a receiver keeps an unknown one rather than rejecting it.
- r4 is the first exercise of this section: `mgmt-v1` and `effects-v1` arrived as features + new fields/types with zero changes to any r3 message. An r3 peer receiving an r4 hello sees two unknown feature strings (ignored); an r4 peer receiving an r3 hello simply never emits r4 vocabulary. **Companion conformance vector:** an r3-shaped `call` (no `surface` field) MUST be accepted by an r4 serving side as `surface:"tool"`; a `call` with an UNKNOWN `surface` value MUST produce the typed `fed_bad_call` refusal — never a deserialization failure, never a session close.

## 12. Protocol violations (post-auth)

A violation from an **authenticated** peer (oversize declared lengths — including a `catalog` body over the r6 type-dependent cap, non-hello first frame, frames before negotiation, nonzero body on a bodyless type, §5.0 strict-JSON or header-schema failure, a catalog exceeding a §7.2 rejecting Class-A cap (module count or per-module tool count, not the module-dropping operations cap), frame-assembly budget/buffer-cap breach; a `call` with `framed: true` on a session that did not negotiate `framed-calls-v1` (r6.9); and, under r6.7, any of the six subscription types (§5.1) on a session that did not negotiate `subscribe-v1`, a subscription frame received in the wrong direction (for a serving-only side such as callosum, any `open`, `subscription_refused`, `notice` or `end`), a `subscribe` whose `id` is not greater than every earlier `subscribe` id on the session, a subscription header with a missing or extra member, an `id`, `module`, `op`, `code` or `reason` outside its §5.1 rules, a non-empty body on `open`, `subscription_refused`, `unsubscribe` or an `end` with a known reason other than `module_error`, or an `end {module_error}` whose body is not the §5.1 error object) is handled fail-loud: best-effort `bye {code:"fed_protocol_violation", message:<what>}`, close session, log (within I4 limits). In-flight effects fail as session loss (§9). Violations are never silently tolerated — an authenticated peer sending garbage is a bug or a compromise, and both must surface. During a rotation drain, the peer cannot know the drain started until the bye is sent: otherwise valid pre-bye traffic is legal, with a new `call` receiving a zero-dispatch `fed_busy` while `catalog`, `effect_status`, `effect_status_result`, `call_frame`, `call_cancel`, and `keepalive` are processed normally, and a new `subscribe` receiving `subscription_refused {code:"fed_target_unavailable"}` while `unsubscribe` is processed normally (§3.5). Traffic arriving after the rotation bye is unread, not classified as a violation. (A duplicate `effect` on a NON-ledgered call using §8.2's ring path is the one deliberate exception: it gets the typed per-call refusal `fed_duplicate_effect` rather than a session close, because the session's other in-flight effects are innocent. A LEDGERED duplicate follows §8.8 steps 1–3 — recorded replay, fence, or expiry — and MUST NOT receive `fed_duplicate_effect`.) A subscription is never answered `subscription_refused` for a violation: `subscription_refused` is for a well-formed `subscribe` that §8.9 admission turns down, and a malformed or out-of-order subscription frame closes the session like any other violation. Two subscription cases look similar but are NOT violations: an `unsubscribe` for an unknown, refused or ended id (ignored, §8.9), and an unknown refusal `code` or end `reason` (kept as a string).

Under r6.8 these are also violations (§3.7): `share_ready`, `share_call` or `share_result` on any session that is not a share session; a hello with `session_kind: "share"` from the Noise responder; on a share session, any type other than the three share types, `keepalive` and `bye`, including an unknown type; a share frame in the wrong direction; any frame from the phone other than `keepalive` or `bye` before `share_ready`; a `share_call` while another is unanswered, or past `SHARE_CALLS_MAX`; a share header with a missing or extra member, a non-canonical `share_id`, a `module` outside its §5.1 rule, or an unknown `k`; `never_ran` that is not `true`, or on a `k` other than `error`, or on a code that cannot carry it (`fed_bad_call`, `fed_dispatch_ambiguous`, `fed_share_id_conflict`, `fed_share_expired_id`, `fed_share_outcome_withheld`, or a code without the `fed_` prefix); a body on `share_ready` or an `in_progress` result; an `error` body that is not the §8.5 error object; and a `share_call` or `share_result` declaring a body over its type-dependent cap. A share hello with `connection_attempt_id`, or a hello with an unknown `session_kind`, is not a §12 violation: it gets `fed_limits_unsupported` (§6).

Under r6.13 these are also violations (§3.9): a hello with `session_kind: "leaf_bridge"` from the Noise responder; `bridge_ready` on any session that is not a leaf bridge; `bridge_request` or `bridge_refused` on a session that is not an ordinary session that negotiated `leaf-bridge-v1`; a bridge header with a missing or extra member, a `bridge_id` other than 32 lowercase hex characters, or a `bridge_refused` `code` other than `fed_bridge_unavailable` or `fed_busy`; a body on any bridge type; on a leaf bridge before the switch, any frame from the hub computer other than `bridge_ready` or `bye`, any frame from the bridging computer other than `bye` (a `keepalive` included), and any bytes behind `bridge_ready` in its Noise record. After the switch a bridge carries no frames, so nothing on it is read as one. A bridge hello with `connection_attempt_id` or a malformed or misplaced `bridge_id` is not a §12 violation: it gets `fed_limits_unsupported` (§6).

Under `share-v2`, a `share_call` past `SHARE_V2_CALLS_MAX` or `SHARE_V2_BYTES_MAX` is a violation, checked with the one-outstanding rule at its declared body length. `framed: false`, a non-boolean `framed`, or any `framed` on a v1 share session is a header-schema violation. Framing/head failures inside an admitted-size body are `fed_bad_call`, not violations. Exhausting the per-peer share byte reservation is backpressure, not a violation.

Under r6.10, `pair_commit`, `pair_nonce`, `pair_reveal` and `pair_confirm` on an ordinary or share session are protocol violations, whatever was negotiated (§3.8). `pair_confirm` is only for computer pairing. The first three are also used on a remote ceremony with a different closed schema (§3.10). A computer pairing session has no ordinary close codes: §3.8's strictness ends the attempt with `bye {code:"fed_pairing_failed"}` instead.

The seven §3.10 C↔T control types are protocol violations outside a feature-negotiated ordinary computer session, and their wrong direction, excess or missing members, invalid fields, or bodies are violations even there. A §3.10 D↔T-only type on any other session (including a status request on a ceremony) is a violation. On the standalone D↔T purposes, their closed vocabulary, order, direction and member rules apply, including the first-frame window binding on a ceremony and the one request/one answer limit on status. A ceremony violation ends the attempt without a grant; a status violation closes without a pin. Neither purpose uses ordinary-session close codes. The optional phone attestation handling is the exception described in §3.10.

## 13. Profile v1.5 (the config this protocol reads)

Profiles are plain JSON files. `ck callosum` is a convenience + validation layer,
not a second config format; hand-authored files remain valid if they satisfy
this section.

**This section records the profile shape the wire protocol was designed
against, not the current file format.** The authoritative schema is the
parser, `crates/fed-core/src/profile.rs`. The shipped profile differs in
these ways:
- Peers name a shared `expose_profile` from top-level `expose_profiles`, a
  map from profile name to the list of operations that profile exposes,
  instead of carrying an inline `expose` list. Several peers can share one
  profile, and editing it applies to all of them.
- Trust lives in the roster, set by the pairing ceremony, not in a `verified`
  field.
- Assigning a consumed-service entry, including phone-only vault operations,
  to a rostered `app` is a profile validation error.
- The parser accepts further fields, such as the rendezvous settings and
  `wan_port_mapping`.

The wire rules below hold whatever the file shape: deny-all by default, the
exposure check on every call, and immediate revocation.

Top-level fields:

| field | type | default | constraint / meaning |
|---|---|---|---|
| `device_key_path` | string | required | JSON key file `{private_key_hex, public_key_hex, ed25519_private_hex?}` (the optional Ed25519 seed is rdv-wire §2.1's companion signing key); MUST be mode `0600`; the private keys stay on this device and are never sent to a peer |
| `listen_addr` | string | absent | omit on a dial-only node |
| `audit_retention_ms` | integer | `2592000000` (30 d) | minimum `3600000` (1 h); age window for local serving-audit rows — older rows are pruned in bounded batches behind a chain checkpoint that keeps the retained audit log tamper-verifiable |
| `audit_max_rows` | integer | `500000` | minimum `1000`; local serving-audit row target — a storage-safety backstop allowed to prune rows still inside the age window under pressure |
| `peers` | array<peer> | `[]` | zero or more pinned peers |

Per-peer fields:

| field | type | default | constraint / meaning |
|---|---|---|---|
| `name` | string | required | display only; never identity |
| `public_key_hex` | string | required | 64 hex chars, decodes to 32 bytes, MUST identify a non-small-order X25519 public key (checked at load; the Noise library performs no such check) |
| `address` | string | absent | omit if that peer dials us |
| `expose` | array<object> | `[]` | each entry is `{module, tool}` or `{module, operation}`; exactly ONE axis per entry; duplicate `(module, axis, name)` entries are invalid; absent/empty = deny-all |
| `verified` | bool | `false` when absent | **Fail-loud rule (r6.2, supersedes the phase-2 compatibility exception):** a peer with a non-empty `expose` list and no explicit `verified` field is a LOAD ERROR (the exposure would be dead weight at best and a silent trust promotion at worst); loaders MUST reject the profile, never default the field in either direction |
| `bind_identity` | object | required | `session` is a required non-empty string; legacy `project_root` is accepted but ignored, and new pairing entries omit it; `harness` is forbidden in the profile and callosum-stamped from the live roster class (§8.4) |
| `max_body_bytes` | integer | `16777216` | range `[4096, 4294967295]` |
| `max_in_flight` | integer | `64` | range `[1, 4096]` |
| `max_subscriptions` | integer | `16` | r6.7; range `[1, 64]`, a value outside it fails the profile load; this side's cap on the peer's live §8.9 subscriptions across its sessions, pending ones included. Sent in every hello that lists `subscribe-v1` (§6), and it also sets the open-rate burst, max(30, value), and bounds each watch route's cap. A non-default value is reported among the profile's non-default settings. |
| `keepalive_interval_ms` | integer | `15000` | range `[1000, 60000]` |
| `default_deadline_ms` | integer | `300000` | range `[1, 3600000]`; minted onto every outbound call (§8.1); also the origin's monotonic parking budget (§3.5) |
| `reconnect_grace_ms` | integer | `90000` | range `[1000, 300000]`; successor grace measured from entering dormancy, not renewed by failed reconnect attempts (§3.5) |
| `ledger_retention_grace_ms` | integer | `86400000` | optional retention grace after a peer-confirmed watermark (§8.8) |
| `max_ledger_rows_per_peer` | integer | `4096` | minimum `1` |
| `max_ledger_bytes_per_peer` | integer | `268435456` | minimum `4096` |
| `ledger_dispatch_max_ms` | integer | `min(default_deadline_ms × 2, 7200000)` | range `[default_deadline_ms, 7200000]` |

Validation and semantics:

- **Explicit `null` is a load error for every optional numeric field** (the
  two audit knobs and every per-peer integer above). Omit a field to get its
  default; `null` is refused rather than read as "default", so a templated
  or half-deleted value cannot quietly run as a setting nobody chose.
- **Profile load validation (fail-loud at startup):** a peer `public_key_hex` MUST decode to 32 bytes; the profile is REJECTED if any peer key equals this device's own public key (self-peering), duplicates another peer's key, or collides with another peer's **fingerprint**; X25519 low-order/small-subgroup points are rejected. `snow` performs no all-zero or small-order check of its own (it completes a handshake whose Diffie-Hellman results are all zero), so rejecting them is the implementation's own job and is required, not optional: at profile load, and again for a remote static as it is received (callosum checks in the IK pin check and in both pairing trials).
- Deny-all default: a peer with no `expose` list can connect, exchange catalogs (receiving an **empty** snapshot from us), and call nothing. `expose` entries are structured objects, not delimited strings — no split-character ambiguity, and both fields are validated against the §7.1 identifier rules at load.
- **Verified gate (both directions):** `verified: false` does NOT block Noise session establishment or keepalive. It only makes the exposure set behave as empty in both directions: (1) the serving side advertises no tools or management operations to that peer and refuses every forwarded call at the exposure boundary, and (2) the receiving side builds no `fed:<fp>:*` loopback providers from that peer's advertised snapshot.
- The device private key never leaves `device_key_path` (I4); keygen is explicit (`ck callosum keygen`), never implicit.
- Profile reload semantics (hot vs restart) are implementation-specific, not wire; on any exposure or verification change the serving side MUST enforce the new profile on the next catalog snapshot and the next call taken under that profile (§8.3's per-call check makes stale-catalog exploitation structurally impossible).
  Callosum applies exposure-only edits without reconnecting: existing sessions and unrelated subscriptions remain open, the next catalog and call use current effective exposure, and withdrawn watches end `not_exposed`. A call captured before an effective exposure edit but not yet through the final authorization check that marks it running is refused, even if the capability is subsequently re-exposed; work already past that check may finish. Trust and membership changes can still invalidate an established transport, even after membership is restored.
- **Peer removal / key change is immediate revocation:** when a reload removes a peer or changes its pinned key, the fed-module MUST immediately close all sessions for the old key (no `bye` owed — the peer is no longer trusted), tear down every `fed:<fp>:*` loopback provider connection (consumers get GOODBYE), cancel serving-side in-flight effects from that peer, and forget its catalog/generation state. The old key never completes another handshake.

### 13.1 Verification code derivation (r4.1)

Given the two long-term device static public keys, both operators compute the
same short manual verification code as follows:

1. Sort the two 32-byte public keys byte-wise ascending.
2. Compute `SHA-256("fed-verify-v1" || lower_key || higher_key)`.
3. Take the first 20 digest bytes, interpret them as a big-endian integer, and
   reduce it modulo `10^30`.
4. Render the result as a zero-padded 30-digit decimal string, grouped as `6 ×
   5` digits.

Test vector:

```
pubkey A (hex): 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
pubkey B (hex): 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
sha256:         a66f6c12ca873029c17723848479d3f32e649ff8ce1c6bd0bc1ec4ce88f2e0a2
verify_code:    96328 80093 81453 53119 85971 44568
```

Sorting makes the code order-independent by construction: both machines print
the same value for the same pinned-key pair. Swapping either pinned key changes
the code.

**v2: binding the machine ids.** When both sides of a pairing know each
other's machine id (16 bytes, carried as 32 lowercase hex characters), the code
also binds those ids, so matching codes mean the operators compared key and
machine together:

1. Sort the two public keys byte-wise ascending, as in v1. Each machine id
   travels with its own key: it is ordered by its key, never by its own value.
2. Compute `SHA-256("fed-verify-v2" || lower_key || higher_key ||
   id_of_lower_key || id_of_higher_key)`, where each id is its 16 raw bytes
   (the 32 hex characters decoded).
3. Render the digest exactly as v1 steps 3 and 4.

If either side has no machine id (a phone has none), the code is v1,
unchanged. Vectors for both versions are in
`test-vectors/fed-wire/verification-code.jsonl`; callosum's tests check them
against its production function.

## 14. Conformance checklist (phase-1 gate)

1. **Exposed call succeeds:** laptop agent calls `fed:<vps-fp>:stub` tool over the real WAN path; result returns; audit row `allowed` + terminal outcome on the VPS.
2. **Refusal at the boundary:** call to a non-exposed tool on the same module returns `fed_not_exposed`; assert **zero loopback frames** toward the serving subc for that call; audit row with the refusal code.
3. **Invisible ≠ refused only:** the non-exposed tool never appears in the origin's re-exported catalog.
4. **Keepalive-loss partition:** severing the WAN link (or SIGSTOP on one fed-module) drives the peer's reaper within the staleness window plus the §9 adjudication grace; local consumers of `fed:*` tools observe route-GOODBYE (connection-granular); a NON-ledgered in-flight call's local consumer arm settles outcome-unknown class. (A LEDGERED in-flight effect's local-consumer arm fails `fed_partition` while its durable row stays unsettled for §8.8 reconciliation — see §14c vector 3; the partition never durably settles a ledgered row.)
5. **Deterministic dialer + simultaneous-dial:** both-addresses config converges on the one session §2.1's simultaneous-dial rule keeps (lower attempt id, else lower-pubkey initiator, else incumbent); no connection thrash over 60 s.
6. **Caps enforced both directions:** a body over the peer cap fails locally without transmission; an on-wire oversize declaration closes the session as a violation.
7. **Catalog freshness:** remote module restart with a changed provides list propagates via snapshot → P1 update; in-flight calls on other modules of that peer are undisturbed.
8. **Cross-version tolerance:** a hello with unknown fields, an unknown feature string, and an unknown frame type is ignored without error; version mismatch closes typed.
9. **Effect-id discipline:** serving side observes strictly increasing `seq` per incarnation across a crash-restart of the origin (block reservation proof); incarnation changes on store recreation; catalog `generation` also survives restart (persisted) — a restarted peer's first snapshot is not discarded as stale.
10. **No plaintext leakage:** packet capture of a full session shows nothing but outer record lengths + Noise ciphertext; no tool names, module ids, or key material on the wire outside the tunnel.
11. **Duplicate effect refused:** a replayed NON-ledgered `call` header (same incarnation+seq, in-flight and settled-ring variants) gets `fed_duplicate_effect` with zero loopback frames. A replay of a LEDGERED effect is not this vector: per §8.8 it MUST NOT be answered `fed_duplicate_effect`, and resolves through recorded replay (the recorded terminal verbatim, zero dispatch), fence, or expiry, which §14b 6 checks.
12. **Revocation teardown:** removing a peer from the profile mid-session closes its sessions, GOODBYEs its `fed:*` re-exports, and a redial from the removed key dies pre-msg2 with no response bytes.
13. **Sanitized pre-dispatch errors:** with the serving module stopped, a call returns `fed_target_unavailable` and the wire carries no local path/config detail; fuzz: duplicate JSON keys, non-finite numbers, and 200-deep nesting in headers/catalog/call bodies are rejected per §5.0.

## 14b. Conformance checklist (phase-2 additions, r4)

Vectors 4–9 require deterministic fault-injection hooks in the fed-module (test-only crash points: after origin intent fsync / before first write; after serving admitted fsync / before dispatch; after dispatch side effect / before outcome fsync; after outcome fsync / before terminal send) plus a controllable retention clock and scripted module modes (side-effect-then-block, terminal-after-cancel, never-terminal). These hooks are part of slice D/E's deliverable, not an afterthought.

1. **Surface discrimination:** a management call (`surface:"management"`, body `{method,params}`) routes to the ManagementSurface and is exposure-checked on the `operation` axis; a tool call never matches an operation exposure and vice versa (cross-axis confusion test: same string exposed as a tool name must not admit a management method of the same name).
2. **r3 compatibility:** an r3-shaped call (no `surface`, no `mutating`) executes as a tool call on an r4 serving side over a non-effects-v1 session; unknown `surface` value → `fed_bad_call`, session survives; a call missing `mutating` on an effects-v1 session is a protocol violation.
3. **Feature gating:** management snapshots/calls never sent without `mgmt-v1`; mutating calls (including `kind:"mutate"` management ops) never sent without `effects-v1` (typed `fed_effects_unsupported` locally, zero wire traffic); a hello omitting `effects-v1` while ledgered effects are live → `fed_feature_downgrade` refusal.
4. **Ledger WAL ordering, origin:** crash-cut between intent fsync and network send reconciles to `not_sent` with zero serving dispatch (serving epoch unchanged).
5. **Ledger WAL ordering, serving:** crash-cut after outcome fsync/before terminal send → reconciliation finds `recorded`, side-effect count 1, retry dedups. Crash-cut after dispatch side effect/before outcome fsync → no terminal emitted; the orphaned `admitted` row forces `not_found` + `ledger_complete:false` → reconciliation records `ambiguous` (assertions fail on a clean miss). Crash-cut after admitted fsync/before dispatch → same ambiguous answer (honest pessimism; the two cuts are indistinguishable by design).
6. **Fence/dedup/expired ordering:** exact recorded re-send → recorded terminal verbatim, zero dispatch; seq at-or-below the expired floor → `fed_outcome_expired`, zero dispatch; lower unseen seq above the floor → `fed_seq_fenced`, zero dispatch; new incarnation resets the fence space without touching old-incarnation dedup; retention pruning advances the floor so an expired exact replay answers `fed_outcome_expired`, never `fed_seq_fenced`; on the origin, `fed_seq_fenced` and `fed_outcome_expired` each settle the row `ambiguous` (§8.8 disposition — neither proves non-execution), never `not_sent`.
7. **Watermark semantics:** the destination-scoped settlement watermark prunes rows (+ grace) including orphan-set entries; watermark from a different incarnation or regressed value is ignored; a peer's watermark never prunes another origin's rows.
8. **Mutating lane:** during a drain-then-redial rotation with no overlapping primary, concurrent mutating admissions at the origin hit the network in seq order: post-trigger calls park and are not written on the successor until earlier mutating effects have terminally settled or entered recovery. Concurrent pure calls are exempt from lane ordering, park for the successor during the drain, and never move fence/watermark state; a ledgered effect id re-sent as `mutating:false` is still dedup-blocked: it is answered as §8.8 step 1 answers an exact recorded hit (the recorded terminal, byte-verbatim, zero dispatch), never `fed_duplicate_effect` and never a fresh execution. Parked-call capacity, wait-budget and dormancy-grace refusals follow §3.5: local `fed_busy` or `fed_partition`, without an effect suffix, send-log row or transmitted call bytes.
9. **Ledgered deadline honesty:** origin deadline fires → consumer gets ambiguous `fed_deadline` with effect id, NO recorded terminal exists yet; module finishes within `ledger_dispatch_max_ms` → outcome persisted, `effect_status` serves the truth; module exceeds the bound → orphan-set entry, `ledger_complete:false`, serving state released (asserted: no route/corr leak).
10. **Role fidelity:** a management-only module re-exports with ONLY a ManagementSurface role; a mixed module whose operations are all unexposed re-exports as ToolProvider only.
11. **Ledger quota:** a peer over its ledger quota gets `fed_ledger_full` pre-dispatch; the origin durably settles the row `not_sent` (§8.8 disposition); watermark advancement frees quota; a peer whose negotiated body cap times its in-flight admissions reaches the byte quota is refused BEFORE dispatch even while stored bytes are far below the quota (r6.1 prospective accounting).
12. **effect_status limits:** concurrent duplicate queries each get their own lookup and frame; over-rate queries answer `status:"busy"`; a recorded body over the current negotiated cap answers `body_omitted:true` with the outcome kind intact.

## 14c. Conformance checklist (r6 exactly-once hardening)

1. **Epoch honesty:** a serving store recreated between sessions answers under a NEW `ledger_epoch`; the origin classifies every pre-recreation unsettled row `ambiguous`, never `not_sent` — including a `not_found` + `ledger_complete:true` answer from the fresh store.
2. **Epoch-before-busy:** an `effect_status_result` carrying a mismatched epoch classifies immediately (ambiguous arm) even when `status:"busy"`; retry policy applies only to same-epoch busy answers.
3. **Non-settling advisories:** receipt of `fed_deadline` / `fed_cancelled` / `fed_shutdown` / `fed_dispatch_ambiguous` for a ledgered effect leaves the origin row unsettled and the watermark unmoved; the mutating gate toward that peer closes until reconciliation settles the row with truth.
4. **Ambiguous dispatch:** a lost loopback response or dispatch-task death on the serving side leaves the ledger row `admitted` and emits `fed_dispatch_ambiguous`; no fabricated `fed_internal` outcome is recorded or replayed.
5. **Omitted-body replay:** a `call_frame` replay with `body_omitted:true` does not settle the origin row; reconciliation reports the row incomplete until a sufficient cap fetches the recorded body.
6. **Pure-call floor:** a seq at-or-below the expired floor arriving as `mutating:false` is refused (`fed_outcome_expired` class), never re-dispatched.
7. **Regression tripwire:** rolling the serving store back to an earlier same-epoch snapshot and reconnecting trips the origin's sentinel check — the (peer, epoch) is durably poisoned, the poison survives an origin restart, misses classify ambiguous, and health surfaces the poisoned state; a fresh-epoch peer is unaffected.
8. **First-connect barrier:** an origin restarting with durable unsettled rows runs reconciliation synchronously on its FIRST connect — no new mutating call reaches the wire before outstanding rows settle.
9. **Recovery owns settlement:** a retained outbound waiter receives the reconciliation verdict (recorded/not_sent/ambiguous) directly; it never times out into a spurious outcome-unknown after recovery settled its row.
10. **Reclassification:** a catalog refresh flipping a tool or management operation pure↔mutating forces provider re-registration (fresh modes); the next call classifies under the NEW mode — including a mixed module whose only change is a management-operation kind.
11. **Tombstone fail-closed:** a tombstone whose durable append fails still refuses the peer (before, during, and after peer-runtime creation); the append retries to durability; startup replays credential tombstones before the WAN listener binds.
12. **Dedup at capacity (r6 §8.7):** with the execution budget exhausted, a retry of an already-RECORDED effect is answered its recorded terminal (dedup replay), NEVER `fed_busy` — zero-dispatch answers acquire no permit.
13. **Cross-session execution accounting (r6 §8.7):** fill the budget with short-deadline ledgered calls, rotate by drain-then-redial or reconnect; the successor is answered `fed_busy` until the old dispatches reach terminal or bound — permits follow the dispatch, not the session.
14. **Permit release at bound (r6 §8.7):** a ledgered dispatch reaching `ledger_dispatch_max` releases its permit (orphan-set entry, best-effort CANCEL); a subsequent call acquires it. A post-advisory module terminal is persisted and releases the permit without a second wire frame.
15. **`fed_busy` settles not_sent (r6 §8.7):** a mutating call refused `fed_busy` durably settles the origin send-log row `not_sent` before the consumer sees the refusal; the mutating lane does not stay blocked awaiting reconciliation.
16. **Catalog caps (r6 §7.2):** 64 surviving modules / 256 surviving tools / 256 surviving ops pass. N+1 modules or tools is whole-snapshot-rejected with prior provider state untouched before the close, protecting local daemon registrations. N+1 operations drops only the offending module, logs one WARN, and applies the remaining snapshot. Non-object modules, invalid ids, repeated ids (all copies), and repeated tool or operation names likewise drop only the affected modules. Survivor counting: a snapshot over the raw count but under the cap after drop-filtering passes; only modules retaining a usable surface count toward 64.
17. **Catalog body cap (r6 §5/§7.2):** a `catalog` frame declaring body_len = 1 MiB + 1 (or over a smaller negotiated cap) is rejected at assembly BEFORE body buffering; a 2 MiB catalog under a 16 MiB negotiated cap is a §12 violation on an r6 receiver.
18. **Sender suppression (r6 §7.2):** a sender whose exposure exceeds a Class-A cap emits a fresh-generation EMPTY snapshot (withdrawing exposure) plus a local health reason — never the over-cap snapshot, never silence that leaves a stale snapshot live.
19. **Pre-commit permit bound (r6 §8.7):** an admitted-row fsync that never returns does NOT hold the execution permit forever — the receipt-anchored `deadline_ms` (or a cancel/session-loss) releases it exactly once and permanently suppresses dispatch; a write later proven committed stays an admitted orphan and never revives dispatch.
20. **Budget resize across rotation (r6 §8.7):** drain the old session, send its rotation bye, then establish the successor with no overlapping primary. A successor hello advertising a SMALLER `max_in_flight` grandfathers old dispatch permits (never revoked) and blocks new acquisition until usage falls below the new capacity; a larger value applies only to future acquisitions; capacities are never summed.
21. **Multi-peer catalog parse bound (r6 §7.2):** N configured peers each sending a 1 MiB catalog at once do not stack N × 1 MiB of concurrent DOM parses — the process-wide catalog-parse bound transport-backpressures the excess; no peer is charged a protocol violation for it.

## 14d. Conformance checklist (QR pairing, §3.6)

The `fed-pairing-v1` vectors drive these, through each implementation's real responder or initiator path.

1. **Bytes:** the QR codec and every refusal, the PSK, the three-output HKDF, messages 1 and 2 with fixed keys and ephemerals, the handshake hash, and the four confirmation words, all byte-identical to the vectors.
2. **Zero bytes on every refusal:** a wrong secret, an expired or used window, no window, a plain IK message 1 from an unpinned key, and a replayed message 1 each get no response byte.
3. **Foreign key:** the right secret from a key not on the account's device list gets zero bytes, shows no prompt and leaves the window open; a legitimate dial afterwards succeeds.
4. **Equal work:** with a window open and a wrong secret, and with no window, the responder runs the same DH, HKDF and AEAD sequence. This is counted, never timed.
5. **Atomic claim:** of two initiators proving the same secret, exactly one gets message 2.
6. **Quarantine:** a stray frame from the phone while pending is dropped, dispatches nothing and doesn't extend the 120 s deadline; the session can still end granted.
7. **Result frames:** `pairing_result` granted is sent only after the roster write; `bye {code:"fed_pairing_declined"}` follows a decline or mismatched words, and `bye {code:"fed_pairing_expired"}` follows the 120 s limit or a replacing window, each with no body; strict parsing of `pairing_result`; `pairing_result` on an ordinary session is a protocol violation.

## 14e. Conformance checklist (share-v2)

- Both sent and received hellos select v2; a v1-only peer or a pre-sweep or pre-catalog hello never upgrades. Ordinary framed-call negotiation does not enable share framing.
- Closed share headers accept only optional `framed: true` on v2. False, non-booleans and any `framed` on v1 violate §12.
- Body caps, both session budgets and the one-outstanding rule are checked at the declaration, before buffering. Exact call and byte caps pass; the next declaration fails. Replays and refusals consume both budgets. V1 limits remain unchanged.
- Per-peer reservations charge twice the framed declaration against the four-frame pool, backpressure across newest-wins replacement and detached large calls, and release on panic and replacement while waiting. Unframed bodies bypass the pool. Raw bodies are dropped after canonicalization.
- Every invalid framing form and bad head yields `fed_bad_call` before lookup without `never_ran`. Canonically equal heads replay. Different modules, heads or payloads conflict.
- Recorded replay on a second v2 session survives catalog changes. A `not_run` row rechecks current exposure and payload limits, in step-4 order. Payload refusals always carry `never_ran`.
- Framed dispatch reaches the ordinary framed path with `FLAG_BINARY`. Only whole-call non-dispatch proof permits a dispatch failure to record `not_run`. A boot sweep makes a framed running row ambiguous before advertising.
- The phone pins rule-T framing and payload references, per-upload ordered slots and visible-call gates, atomic claim/abandon fences, outbox exclusion, and version-1 ledger decoding (§3.7).
- The committed `share-v2-vectors-v1.0` files equal the production builders and observed serving outcomes, and their SHA-256 checksums match. The published share-v1 set remains byte-identical.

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
