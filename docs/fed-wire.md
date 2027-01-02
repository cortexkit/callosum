# fed-wire: the callosum peer protocol

This document specifies the protocol that callosum (`ck-callosum`) speaks between a user's paired devices: the Noise IK session, the pairing ceremonies, catalog exchange, forwarding of tool and management calls, the at-most-once effect ledger, subscriptions, and keepalive and partition handling. Callosum is the implementation it describes. The protocol is in use; it grows only through negotiated hello features (§6) and the version rules of §11, and Appendix A records each revision.

Conventions: the key words MUST, SHOULD and MAY are used as described in RFC 2119. The **origin** is the side that forwards a local caller's call out; the **serving** side executes it against its local subc daemon. Every session is bidirectional: each side is the origin for its own outbound calls and the serving side for the peer's.

## 1. Invariants

- **I1: sole WAN endpoint.** Callosum is the only process that binds a non-loopback socket, and only on the profile's `listen_addr`. The subc daemon on each device is unchanged and listens on loopback only.
- **I2: fail closed before authentication.** Except for the authenticated responder paths in §3.3, a failed Noise handshake produces **no** response of any kind: no error frame, no TCP RST timing oracle beyond close, no log line containing attacker-controlled bytes. Drop and close.
- **I3: opaque bodies, with bounded durable retention.** Tool-call argument bodies cross the wire as opaque bytes. For forwarding, callosum parses only the v1 tool-call contract's routing fields (§8.3) for exposure enforcement; it never interprets or logs arguments or results. Call request bodies are not stored; durable outcomes are subject to the effect-ledger retention rules (§8.8). The store file is owner-only (0600).
- **I4: no key material or bodies in logs.** Static/ephemeral/session keys, handshake material, and tool bodies never appear in logs or error messages at any level.
- **I5: identity from the session, never from the message.** Any peer-identity-bearing decision (exposure policy, namespace, effect-id origin, audit) uses the Noise-authenticated static key of the session the message arrived on. A message field claiming an identity is never trusted.
- **I6: address-agnostic transport.** Peer addresses come from the profile only. Nothing in the protocol assumes a private or public address, a hostname or an IP address, or a shared LAN. Moving a peer from the LAN to the WAN is a configuration change.

## 2. Outer transport

- TCP. The dialer connects to the profile's `address` (`host:port`). The listener binds `listen_addr`.
- The TCP stream carries a sequence of **outer records**: `u32 len (LE) || payload`, where payload is one Noise message (handshake or transport).
  - `len` MUST be ≤ 65535 (the Noise message cap). A record declaring more is a protocol violation: pre-establishment → I2 drop; post-establishment → §12 violation close.
  - All multi-byte integers in fed-wire (outer record len, inner frame lens) are **little-endian** — one rule, matching the subc envelope both implementations already speak. fed-wire is deliberately not NoiseSocket-compatible.
- No plaintext protocol bytes ever cross the TCP stream except outer record lengths and Noise handshake messages themselves. There is no plaintext hello, banner, or version probe: version binding is in the prologue (§3.2).

### 2.0.1 WebSocket outer carrier

- A relay pipe MAY carry fed outer records over WebSocket **binary** messages instead of TCP bytes. The payload format inside each message is unchanged: one fed outer record remains `u32 len (LE) || payload`, where `payload` is one Noise message.
- **Framing invariant (normative): exactly one fed outer record per WebSocket binary message.** The receiver MUST validate `ws_message_len == 4 + length_prefix_value` before any bytes reach the Noise or fed-frame layers. The prefix is a consistency check, not the length source.
- Any mismatch is a typed framing failure and the carrier closes fail-loud: empty message, concatenated records in one message, prefix disagreement, or a record split across multiple WebSocket messages are all invalid. Receivers MUST NOT cross-message buffer, splice, or silently truncate.
- The carrier still speaks no plaintext application bytes: only the 4-byte outer length plus Noise handshake / transport payloads live inside the authenticated WebSocket binary messages.
- A relay pipe MAY carry an ordinary session (§3.1), a leaf bridge (§3.9), and the pairing sessions of §3.6, §3.8 and §3.10. A share session (§3.7) never runs over one. The grant doesn't say what the pipe is for: the side that didn't open it finds out from message 1, as described there and in §3.10.

### 2.1 Roles: who dials

- The profile designates the dialer: a peer entry with an `address` is dialed; a peer entry without one is awaited on `listen_addr`.
- If **both** sides have each other's address, the side with the **lexicographically lower 32-byte static public key** (byte-wise comparison) is the dialer. Both sides compute this identically; no negotiation.
- **Reconnect ownership:** ordinarily the dialer redials with exponential backoff (initial 1 s, cap 60 s, ±20 % jitter, unbounded attempts), and the responder does not dial on ordinary reconnect. A session that comes to nothing after its hello, because one side ended it without activating it, counts as a failed dial with a pause of its own: a waiting call doesn't shorten it, and it grows until an active session ends in another way. If only the connection is lost before the session is active, neither side turned it down, and that is an ordinary failed dial. After a rotation bye (§3.5), the first successor dial has no inserted delay; if it fails, backoff resumes from the initial delay. A responder that sent `bye {code:"fed_rekey_needed"}` MAY dial its successor over a dialable static or discovered direct candidate. Relay opening remains reserved for the lower-pubkey preferred initiator; a relay-only responder that is not preferred waits for the dialer's redial.
- **Simultaneous dial** (both dialed anyway, e.g. after a config change or a reconnect race): if two established sessions exist for the same peer static key, both sides keep one and close the other with `bye {code:"fed_duplicate_session"}`. The kept session is chosen in this order, after the §3.5 rotation rule: when both sessions' hellos carry `connection_attempt_id` (§6) and the ids differ, the **lower attempt id**, compared as unsigned bytes; otherwise the session whose **Noise initiator has the lower static public key**; and when both initiator keys are equal (the same side dialed both), the **incumbent** session. Deterministic on both ends; no thrash. "Newest" is never a criterion. A phone is always the Noise initiator and never arbitrates: it sends `connection_attempt_id` and accepts whichever session the computer keeps.
- **A session that no longer answers takes no part in that choice.** A side that holds an established session and gets a second one from the same key first finds out whether the peer still answers on the older one. If it doesn't, the side cuts the older one off at once, without a `bye`, because nobody reads it, and keeps the new one, whatever the ids say. Without this rule, a phone that changed its network could be refused for as long as the computer waited for its old connection to fall silent (§9). The rule of the ids is unchanged for an older session that answers.
  - With `echo-v1`, the side sends an echo request (§9) on the older session. The answer MUST arrive within 2 seconds, however little of a long frame that is already on its way gets through meanwhile.
  - Without `echo-v1`, the older session counts as answering if any frame came from the peer within the last 20 seconds.
  - Between two computers, an older session on which nothing has come from the peer since its `hello` counts as answering, without a request, for the first 20 seconds. The peer may be making the same choice at this moment and not serve that session yet. If both sides asked then, neither would get an answer, and each would keep the session that the other one cuts off.
  - The new session waits meanwhile, with its `hello` done. The side that opened it MUST allow for that before its first answer there; callosum's apps wait 10 seconds.
  - Both sides may still decide differently if the older connection fails while they ask. Then the kept session ends for one of them, too, and it dials again as after any lost connection.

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

- The responder learns the initiator's static key while processing msg1. Unless one of the exceptions below applies, if that key is not pinned: **close the TCP connection without sending msg2** (I2). No "unknown peer" error exists on the wire.
- The initiator verifies the responder's static key by IK construction (the handshake cannot complete against a different static). A completed handshake proves both static keys; an ordinary session still requires both pins.
- Apart from the exceptions below, both static keys are pinned before first contact. A key that has never been paired does not get a reply outside a pairing ceremony. Manual key exchange through the profile prevents key substitution on the connection because the profile provides the keys separately.
- **An open QR pairing window (§3.6).** A QR initiator, over a direct connection or a relay pipe, gets message 2 only if its message 1 proves the window's secret and every §3.6 check passes; otherwise it gets zero bytes.
- **An open computer pairing window (§3.8).** The key it names gets message 2 only for a message 1 under the computer pairing prologue that passes every §3.8 check. That key is still not pinned for ordinary sessions, and every other key under that prologue gets zero bytes.
- **A goodbye to a remembered unpaired device.** On an ordinary direct connection, a message 1 that authenticates a recently unpaired key, or a paired key marked `gone_from_account`, gets message 2 followed by an encrypted `bye` with code `fed_tombstoned` (§9) as the first frame. This applies to every declared device class. The responder closes without reading or sending hello, creating a session, sending a catalog, or writing to the store. The whole response is within the §3.4 handshake limits. It does not apply to a tombstoned key or a key that has never been paired. It does not admit a relay pipe or change how a pairing window for that key is handled. Callosum remembers at most 64 local unpairings, newest first, for up to 90 days; a new pairing forgets the old unpairing. A stranger learns nothing new: making a valid message 1 requires the key's private half. A recorded message 1 can draw message 2, as for a pinned key, but the stranger cannot decrypt the goodbye behind it.
- **Remote pairing is a separate exception (§3.10).** A named key may be admitted under the remote-pairing ceremony or status prologue only by that purpose's rules. Neither admission pins a key for ordinary sessions.

For QR, computer and remote pairing, callosum makes the device admissible for ordinary sessions before reporting the grant when publication finishes within 10 seconds; otherwise it reports the durable grant and the device may need to retry.
- **Share sessions (§3.7) are pinned exactly like ordinary ones.** Nothing in the handshake tells them apart: a share session is an ordinary §3.1 handshake whose initiator's hello carries `session_kind: "share"` and no `connection_attempt_id` (§6).
- **Leaf bridges (§3.9) are pinned exactly like ordinary sessions too**, over a direct connection or a relay pipe: an ordinary §3.1 handshake whose initiator's hello carries `session_kind: "leaf_bridge"`.

### 3.4 Handshake hardening

- **Handshake timeout:** 10 s from TCP accept to handshake completion, else close.
- **Rate limits (responder):** per-source-IP token bucket on msg1 processing (default 6/min, burst 12), applied **before** the DH work where the implementation allows; over-limit connections are closed unread. Global cap on concurrent half-open handshakes: 32; excess accepts are closed immediately.
- **Pre-auth memory bound:** at most one outer record buffer (≤ 64 KiB + 4) per half-open connection. Nothing is allocated per unauthenticated remote identity.
- Accepted residual risk: IK requires the responder to do DH on msg1 to identify the initiator, so a flood forces some crypto work. The rate limiter is the defence. This version has no WireGuard-style stateless cookies.

### 3.5 Session lifetime and rekey

- Noise transport nonces give per-message anti-replay within a session; sessions never resume — every (re)connect is a full handshake with fresh ephemerals, so cross-session replay is structurally impossible.
- **Rekey = drain, then redial.** At **2^32 transport messages sent** on either side, or **24 h age** on the dialer, rotation begins. Once the rotation trigger is applied, the session stops admitting new work, drains admitted effects until quiescence or the drain deadline, sends a rotation bye, and only then does the dialer begin a fresh handshake; sessions never resume.
- **Rotation drain (normative).** The single session in its drain window MAY carry `keepalive`, `bye`, `call_frame`, `call_cancel`, `effect_status`, `effect_status_result`, and `catalog`; a new inbound `call` before the bye is refused with a zero-dispatch `fed_busy` terminal. Admitted effects send their wire terminals before the bye when the drain reaches quiescence. The drain closes on quiescence or at `ledger_dispatch_max_ms + DRAIN_SETTLE_BUDGET_MS` from the trigger, whichever first, with `bye {code:"fed_rekey"}` from the dialer. If the session ends first, a ledgered effect's local dispatch continues per §8.7/§9 (permit and outcome persistence survive the session; reconciliation serves the truth). The §8.7 execution budget is scoped to the peer static key across the draining session and its successor.
- **Lost pure calls.** When a session ends without a reply to a pure call already written to it, whether by rotation or a plain close, the origin's local error MUST name the lost call with `[effect:<inc>:<seq>]`; a call that never reached the wire instead keeps the suffix-free terminal described below.
- **Subscriptions in the rotation drain.** This rule applies only on sessions that negotiated `subscribe-v1`. A subscription (§8.9) never finishes on its own, so a drain that waited for one would never reach quiescence. When the rotation trigger is applied, the serving side therefore ends every open subscription on the session with `end {reason:"rotating"}` before the drain begins, and the origin may resubscribe on the successor. Callosum's local re-export callers must reopen explicitly; callosum never resubscribes for them. A subscription the module has not yet accepted is answered `subscription_refused {code:"fed_target_unavailable"}` once the module answers; one whose `open` is already being sent gets that `open` followed by `end {reason:"rotating"}`. So, besides the types above, the drain window MAY carry `subscribe`, `unsubscribe`, `open`, `subscription_refused` and `end`:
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
- **The goodbye of a session that lost to a new one** gets at most 2 seconds, then the connection is cut off. It stands behind the frame that is being written, and a peer that no longer reads would otherwise hold up the new session until the write times out.
- **Share sessions are outside all of this.** A share session (§3.7) is not an established session for the two-per-key cap, is never arbitrated against another session (neither the §2.1 initiator rule nor the `connection_attempt_id` rule applies to it), and is exempt from rotation: no message count or age triggers a rekey drain on it, and it never sends or expects a rotation bye. Its own lifetime bound (§3.7) ends it first.
- **Leaf bridges are outside all of this too.** A bridge (§3.9) is not an established session for the two-per-key cap, is never arbitrated, and is exempt from rotation: after `bridge_ready` it carries no frames, so it can carry no rotation bye. A bridge whose send nonce reaches the hard backstop below closes, and ck-bus opens a new one.
- Hard backstop: a session whose send nonce would exceed 2^48 is closed immediately (never approached if rekey works; fail-loud if it doesn't).

### 3.6 Pairing sessions (QR pairing, v1)

A computer pairs a new phone by showing a QR code. The QR carries the computer's static key and a one-time 32-byte **window secret**; its byte layout, the parser's refusals and every derivation below are pinned by the `fed-pairing-v1` vectors (`test-vectors/fed-pairing-v1/`), which are normative for bytes. A pairing session exists only to pin keys: it carries no `hello`, no catalog and no calls.

- **Pattern:** `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s`, prologue `subc-fed/1` (§3.2), with empty payloads. Message 1 is exactly 96 bytes and message 2 exactly 48, as for §3.1. The PSK is HKDF-BLAKE2s over the window secret, salted with the computer's static public key, under the label `ck-fed-pair-v1`.
- **The window.** At most one window per computer. It has a single use and expires 5 minutes after it opens. The operator sets the device class and permission group when opening it, so nothing the phone sends chooses them. Opening a new window ends any session pending on the old one with `bye {code:"fed_pairing_expired"}`. A computer without a signed account device list (not enrolled with the rendezvous service) MUST NOT open a window.
- **Responder order (normative).** For every message 1, the computer:
  1. tries plain IK (§3.1) from a fresh Noise state; if that succeeds, the session is an ordinary session and nothing below applies;
  2. otherwise looks up window usability unconditionally and tries IKpsk1 from a fresh Noise state, using the open window's PSK only when the per-source and global failure limiters admit a trial and a window trial can be reserved; otherwise it uses a fixed dummy PSK, so a failed dial does the same DH, HKDF and AEAD work whether or not a window is open or a limiter refuses it; a dummy-PSK success is treated as a failure;
  3. if the tag verified, checks that the initiator's static key is a live, non-tombstoned device in the account's signed device list; if not, it sends nothing, leaves the window open, and records the attempt;
  4. claims the window atomically (in one durable transaction), so exactly one initiator can pass this step;
  5. only then sends message 2.
  Any failure before step 5 sends zero bytes, as in §3.3. Failures count against the per-source and global failure caps. A window trial is reserved only after both limiters admit it, before real-PSK work (including concurrent trials); a rate-limited dummy trial consumes no window trial and persists no window counter. An exhausted window cap also uses the same dummy work.
- **Over the relay.** A pairing session MAY run over a relay pipe (§2.0.1), for a computer that no address of the code reaches: a rented server, a phone on mobile data, a Wi-Fi that keeps its devices apart. Pattern, prologue, secret, claim, words, attestation, result and every other rule of this section stay the same.
  - **Who opens.** Only the phone, with a standalone `relay_open` (rdv-wire §6.6), and only if its key is the lower one (rdv-wire §6.5). A phone with the higher key has no relay here. Both devices must be connected to the account service. The computer never opens a pipe for this.
  - **When the computer takes it.** The computer redeems the grant for a device that isn't paired only while it has a window that is open and unclaimed, and, if the window is attest-only, names that device. Otherwise it treats the grant as if this purpose didn't exist: a device with no other purpose is refused without the computer taking its end of the pipe. It also refuses the grant of a device that its saved account list doesn't have, before step 3 could; so no attempt of such a device is recorded. The grant of a phone that is paired is redeemed for ordinary sessions anyway. For such a phone the computer tries this purpose, too, under the same conditions: only its person can say whether it is to be paired again.
  - **Order of purposes.** The computer tries one message 1 for an ordinary session, then for the purposes of §3.10, then for this section, each from a fresh Noise state and only while that purpose may admit the device. A plain IK message 1 (§3.1) from a device that isn't paired is refused as in §3.3. It is no guess at the secret and counts as no failed trial.
  - **The initiator's key.** It MUST equal the device that the grant names. The computer checks this before step 4, because a claim uses the window up; another key gets zero bytes, leaves the window open and counts as a failed trial. Step 3 then applies unchanged.
  - **Limits.** A relay pipe has no source address, so the device that the grant names takes the place of the source in the per-source failure limiter. The global limiter and the window's trials are the same ones as for direct connections. One device has one pipe in its handshake, its newest: a new one ends an older one that still waits for message 1, because a phone that lost its network can't say that it gave the older one up. The total for unpaired devices is bounded (§10), and the computer drops a grant beyond that. Both hold together with the pipes of §3.10.
  - **A late message 1.** The phone does one handshake at a time (below), so a pipe that is ready can stay silent while a direct address doesn't answer. While the window admits the device, the computer waits 25 s for message 1 after its end of the pipe is ready, and then has 10 s to answer.
  - **Names.** Where the computer logs, records or shows the address of a direct connection, it says `relay`.
  - **The end.** A closed pipe ends a pending attempt as the end of the phone's stream does. The computer sends the result before it closes the pipe.
- **How the phone combines both ways.** The phone MUST NOT have two handshakes of one code in progress: the computer uses the window up before it answers, so the loser of two could waste it.
  - It dials the addresses of the code as before. It starts the relay 1 s after its first dial, or at once when no address is left to try.
  - When one way has a connection while the other is in its handshake, it waits until that handshake has ended, for a pipe that is ready at most the 10 s of §3.4. After a completed handshake it drops the other way.
  - A direct handshake that failed doesn't rule out the relay, because something other than the computer can answer at a private address.
  - It waits at most 15 s from the grant for the computer to take its end of the pipe. A computer that shows no code any more refuses the grant and never takes it.
  - It reports that it couldn't reach the computer only when the relay failed as well.
  - `relay` is not an address: the phone MUST NOT save it as one of the computer's.
- **Timeouts.** §3.4's 10 s handshake timeout runs from accept and ends at message 2; a relay pipe has the limits above instead. §3.5 (rotation, session age, message counts) does not apply to pairing sessions.
- **Pending.** After message 2, the session waits for the operator to type the four confirmation words for at most **120 s** from the claim. The words are derived from BLAKE2s-256 over the ASCII label `ck-fed-pair-words-v1` followed by the 32-byte final handshake hash: the digest's first 44 bits, read big-endian, are four 11-bit indices, most significant first, into the BIP-39 English word list (`bip39-english.txt` in the vectors, SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`). Both sides compute them; the phone shows them and the operator types them on the computer. Neither side sends keepalives. The phone MUST NOT send any frame except the one `pairing_attestation` frame below; the computer drops any other frame it receives, dispatches nothing for it, and never extends the deadline because of it. The phone MUST NOT apply its normal staleness timeout here: it waits at least **130 s** after message 2 before treating silence as no answer. The phone keeps its connection open, both directions, until the result: when the computer reads the end of the phone's stream or a transport error before a decision, or cannot write message 2, it ends the attempt at once, and its words can no longer be confirmed. A computer that restarts ends every claimed or pending attempt the same way; only a window nobody has claimed survives a restart.
- **Attestation (optional).** A phone pairing as class `phone` MAY send one frame right after message 2, before the words are typed. The phone SHOULD make its proof and send this frame before it shows its words: the person confirms on the computer as soon as the words appear, and a proof that arrives after that is lost. A phone paired without a proof is offered nothing that modules declare for phones (§3.6.1), and no later session can bring the proof. So when the phone can make one but the attempt fails for a passing reason, such as Apple's service being out of reach, it SHOULD try again for a while and otherwise close the connection before it shows the words. Nothing is paired then, and the person needs a new code. The App Attest form is `{"type":"pairing_attestation","key_id":"<base64url>","attestation":"<base64url>"}`, with no body and at most 16 KiB of header. `attestation` is the CBOR object from Apple App Attest `attestKey`, made with `clientDataHash = SHA-256(SHA-256("ckpair-attest-v1" || h))`, where `h` is the final IKpsk1 handshake hash (the same `h` the words come from). The computer verifies it offline as Apple specifies for servers: the `x5c` chain to Apple's App Attestation root, the nonce extension `1.2.840.113635.100.8.2` equal to `SHA-256(authData || clientDataHash)`, `key_id` equal to SHA-256 of the leaf's public key and to `authData.credentialId`, `rpIdHash` equal to SHA-256 of the computer's configured App ID, `signCount` 0, and `aaguid` `appattest` followed by seven zero bytes (production). Certificate validity periods are not checked against the computer's clock. On success, the roster row records the attested public key, counter 0 and `build_class: production`. A missing, malformed, oversized, second or failing attestation never fails the pairing: it completes under the operator's class and group with no `build_class`. The frame chooses nothing: class and group stay the operator's. A computer that predates it drops it under the pending rule, so the frame needs no new QR version.

  App Attest is the iOS form of this proof, and the only one without a `format` member. The frame's Android form is exactly `{"type":"pairing_attestation","format":"android-key-attestation","chain":["<base64url>",...]}`, under the same rules: no body, at most 16 KiB of header, the first well-formed `pairing_attestation` of either form counts, and nothing in it chooses class or group. `chain` holds 1 to 10 non-empty DER certificates as unpadded base64url, the key's own first and the root last. A member more or less, another `format` or other base64 makes the frame malformed. The phone creates a new P-256 signing key in its secure hardware with the attestation challenge `SHA-256("ckpair-attest-v1" || h)`: one hash, not the two of App Attest. The key signs without asking the person, because it signs at every connection.

  The computer checks the chain on its own, except for Google's list below. It MUST refuse the proof unless:
  - each certificate is signed by the next one, the last is one of Google's hardware attestation roots, and no certificate but the key's own claims to describe a key;
  - every certificate is valid now, with a day of tolerance. Only a chain that the phone's maker installed may have expired, because nobody can renew it. That is a chain of exactly 4 certificates in which the subject of the one below the root has a serial number (2.5.4.5), and neither that subject nor an extension names Google's provisioning service;
  - the key was generated in secure hardware, is a P-256 key only for signing with SHA-256, and needs no confirmation by a person;
  - the challenge is the one above;
  - the phone's bootloader is locked and its system is verified;
  - the app is exactly the package and signing certificate that the computer expects;
  - no serial number of the chain is on Google's list of withdrawn keys (`https://android.googleapis.com/attestation/status`), whatever the list says about it.

  A copy of that list is usable for 7 days. Without a usable copy the proof is **waiting**: the phone is paired without the mark, and the computer decides as soon as it has the list, for at most 30 days. An **accepted** proof records the attested public key, its format and `build_class: production` on the roster row, without a counter. If a serial number of an accepted chain is listed later, the proof is **withdrawn**: the row keeps the key and loses `build_class`. An entry that disappears again changes nothing. The computer keeps the serial numbers for this and not the chain. The phone reads the state and the reason with `callosum.own_proof_read` ([push-wire](push-wire.md)).
- **A device that is paired already.** Steps 3 and 4 don't ask whether the computer has a pairing with the device. It can have one that the phone knows nothing of, because the result got lost, the person said no on the phone, or the phone forgot the computer. So a grant replaces an older pairing of a phone, a simulator or a desktop app in one durable transaction. The end is the same as after unpairing the device first: a new pairing with the class, group and access of this window, and nothing of the old one, neither its approval key nor its release-build proof nor what was chosen for it. Only the record of its calls (§8.8) stays, so that the device can still learn what became of a change that it had open. An ordinary session that is still open ends like at a rotation (§3.5), and the device dials again. The computer SHOULD tell its operator before the words are typed that the device is paired. It declines a device that it has paired as a computer (§3.8) or through an organization: a code says nothing about those. An attest-only window (below) replaces nothing.
- **Attest-only windows.** A computer MAY open a window only to record a release-build proof for a phone it has already paired, so the phone need not be unpaired to prove its build. The window names that phone's static key. At the claim, besides being a live account device, the initiator's static key MUST equal the named key; any other key is refused exactly as a device off the account is (zero bytes, the window stays open, the attempt is recorded). Pending, attestation and the words work as above. On confirmation the computer records only the proof (the attested key, counter 0 and `build_class: production`) on the phone's existing roster row, after checking in the same transaction that the row is still verified, of class `phone` and not tombstoned; class, group, keys and the pairing itself are unchanged. With no verified proof, or when that check fails, nothing is recorded and the result is `bye {code:"fed_pairing_declined"}`. An Android proof that is waiting is recorded like an accepted one and replaces what the row had. The result for a refused one is `declined`, too; the computer keeps its reason for the phone if the row has no attested key, and otherwise changes nothing, so the phone's old key still works. If an Android phone has no accepted proof after the window, or an iPhone's proof took the place of an Android one, the phone's approval key goes in the same step (§8.3). The QR payload and every frame are the same as for a new pairing, so the phone sees no difference and needs no change.
- **Result.** The computer's only frame on a pairing session is the result:
  - `{"type":"pairing_result","outcome":"granted"}`, with no body, sent only after the phone is durably rostered under the window's class and group. The computer then closes the transport; the phone sends no `bye`. Later sessions are ordinary §3.1 dials.
  - `bye {code:"fed_pairing_declined"}`: the operator declined, typed words that didn't match, or the computer couldn't pair the device although they did. The phone doesn't learn which; the computer tells its operator.
  - `bye {code:"fed_pairing_expired"}`: no decision within 120 s, or a newer window replaced this one.
  Both byes have no body and no `message`. The result carries no machine id; the phone learns it as §6 (`machine_id`) says. With no frame at all, the phone treats the attempt as no answer: a wrong, expired or used secret and an unreachable computer look the same by design.
- **What the phone checks itself.** A QR code doesn't prove who made it: a fake one leads the phone to the faker's computer, which sends `granted` whatever the person does, while the person's own computer never asks for the words.
  - Before it dials, the phone MUST look up the code's key in its account's signed device list. It MUST NOT dial a key that isn't there as a live device with the `fed-serve` capability.
  - The phone MUST NOT save the computer's key on `granted` alone. After `granted` it asks the person whether the computer accepted the words, and only a yes saves the key. The transport is closed by then, so the question has no time limit and nothing about it is sent.
  - The exception is a computer that the phone has already paired, as in an attest-only window or when the person pairs the same phone again. Its `granted` needs no question, and the phone saves nothing: the handshake completes only with the computer that holds the paired key, so a fake code can't lead elsewhere.
- **Strictness (exception to §5's additive rule).** On a pairing session, any frame from the computer other than those three, unknown fields on `pairing_result`, an `outcome` other than `granted`, or a nonzero `body_len` is a protocol violation, and the phone closes without pinning. So is a `bye` whose `code` is not `fed_pairing_declined` or `fed_pairing_expired`, or that carries any field besides `type` and `code`; that includes `fed_goodbye` and `fed_rekey`, because a session that never exchanged `hello` has no ordinary close codes. A `pairing_result` on an ordinary session is a protocol violation (§12). New computer-to-phone pairing vocabulary comes with a new QR version, never as an additive field. A phone-to-computer frame may be added under the same QR version only when computers that predate it drop it under the pending rule, as `pairing_attestation` is.

### 3.6.1 Session assertion

On an ordinary session with a computer that recorded an attested key at pairing, the phone MAY send `{"type":"session_assertion","assertion":"<base64url>"}` as its **first frame after `hello`**, with no body. `assertion` is the CBOR object from App Attest `generateAssertion`, made with `clientDataHash = SHA-256(SHA-256("ck-session-assert-v1" || h))`, where `h` is this session's IK handshake hash. The computer checks the signature by the recorded key over `SHA-256(authenticatorData || clientDataHash)`, the `rpIdHash`, and a counter strictly greater than the recorded one, and it records the new counter durably before using the result. Only then do this session's local routes carry `build_class: production` in their bind (§8.4). If any other frame arrives first, the frame is malformed, or a check fails, the session has no `build_class` for its whole life; the session itself is unaffected and no error is sent. A second `session_assertion`, or one on a share session, is ignored. A computer that predates this ignores the unknown frame type after `hello` (§5.1), so no hello feature is needed.

The local daemon's operator-confirmation shortcut reads `build_class`, and modules that require a release build read it from the route as `peer_build` (`peer-build/v1`; the vault and Approvals do). It never changes the device's class.

**Android.** The frame's Android form is exactly `{"type":"session_assertion","format":"android-key-attestation","signature":"<base64url>"}`, in the same place and under the same rules. `signature` is a DER ECDSA signature with SHA-256 by the attested key over the 32-byte message `SHA-256("ck-session-assert-v1" || h)`, as `SHA256withECDSA` makes it. There's no counter: `h` is new in each session, and the key can't leave the phone's hardware. The recorded row decides which form the computer checks; the other form earns nothing, whatever key made it. The state of the proof decides what a valid signature gives:

| Recorded proof | Actions that modules declare for phones | `build_class: production` |
|---|---|---|
| App Attest, or Android `accepted` | offered | yes |
| Android `withdrawn` | not offered | no |
| Android `waiting` or `refused`, or none | not offered | no |

Everything that approves, registers a key or uses the vault asks for `build_class`, not for the offer. When the state of a phone's Android proof changes, the computer takes the mark from that phone's open sessions at once and ends them by a rotation (§3.5), so the next session starts with the new state. Its approval key goes with an accepted proof (§8.3). A computer that predates this form ignores it.

### 3.7 Share sessions

This section applies only to a computer that advertises `share-v1` (§6), and its v2 rules only when both hellos list `share-v2`.

A share session is a short-lived second session from a phone to a paired computer, opened by a process that is not the phone's app (for example, the share extension on iOS) while the app may hold its own ordinary session to the same computer. It exists to run a few management calls, each at most once, without disturbing the app's session. It carries no catalog, no `call` and no subscription. The serving side is the computer; the phone only dials. The roster class `app` is distinct from `phone` and never receives phone-only or computer-only vault authority on a share session.

Its limits are named in §10 and their values appear only there. The share-v1 vectors (`test-vectors/share-v1/`) remain normative for v1. The `share-v2-vectors-v1.0` vectors (`test-vectors/share-v2/`) add v2 framing, negotiation, budgets and record cases.

**Discovery.**
- A computer lists `share-v1` in **every** hello it sends (§6) once the boot sweep succeeds (§8.10 Restart), even before its local catalog loads. A computer implementing share-v2 also lists `share-v2` once that catalog has loaded. Before the sweep succeeds it omits both.
- The phone records, per computer, whether that computer's latest hello listed `share-v1`, somewhere both of its processes can read (for example, the App Group on iOS). It opens share sessions only to computers recorded as listing it. A share whose id has no rule-T mark (below) and whose computer is not recorded as listing `share-v1` goes the ordinary way instead; a marked id never does.

**The share hello.**
- The phone requests v2 by listing `share-v2`. A share session uses v2 rules only when both the hello the computer sent and the hello it received list `share-v2`. Otherwise it uses exactly the v1 rules. `share-v2` permits §8.1 framing on share calls without negotiating `framed-calls-v1`; the app's ordinary-session negotiation has no effect here.
- The phone (always the Noise initiator) sends an ordinary §6 hello with `session_kind: "share"`, and MUST NOT include `connection_attempt_id`. The other fields carry the app's persisted values (`incarnation`, `ledger_epoch`), so that a computer that predates share sessions can read it as an ordinary hello. A computer that understands `session_kind` ignores the share hello's `incarnation`, `ledger_epoch`, `key_record` and `key_record_seen`, and never stores them.
- A share hello that carries `connection_attempt_id`, and a hello whose `session_kind` is anything other than the string `"share"`, are refused with `bye {code:"fed_limits_unsupported"}` and closed (§6). Neither is ever arbitrated.
- A hello with `session_kind: "share"` from the Noise responder is a protocol violation (§12). Pairing sessions (§3.6) carry no hello at all.
- Without `session_kind`, a session is ordinary. A phone that predates share sessions therefore gets ordinary sessions from a computer that supports them.
- *Non-normative: a computer that predates share sessions* ignores `session_kind` and treats a share hello as an ordinary session. With no `connection_attempt_id`, §2.1 arbitration falls to the initiator-key tie-break. When the app's session was also dialed by the phone, both initiator keys are the phone's, the incumbent session wins, and the share session gets `fed_duplicate_session`. When the app's session was dialed by the computer over a relay, the keys differ, and the share session may win and cut the app's session once (the app redials). This happens only when the phone's `share-v1` record is stale for a computer that has been downgraded to a version without share sessions; the promise that a share session never cuts the app's session is made only for computers that currently list `share-v1`.

**The ready gate.** The computer's hello goes first (§6), before the phone has asked for anything, so it cannot answer a share request. After both hellos it sends exactly one of:
- `share_ready`: the computer took the peer's share slot (below), and calls may follow;
- `bye {code:"fed_share_unsupported_transport"}`: the session arrived over a relay pipe (§2.0.1). Share sessions run only on direct connections; v2 does not change the transport rule;
- `bye {code:"fed_share_unavailable"}`: the computer cannot serve share sessions now (§8.10 Restart).

The phone MUST NOT send any frame other than `keepalive` or `bye` before `share_ready`. The phone reads the computer's hello before it sends its own. When that hello lacks `share-v1`, the phone closes without sending any frame, its hello included. The phone treats a session that closes before `share_ready`, for any reason, as "not attempted on this session"; rule T says what that allows.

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
- A share session lives `SHARE_LIFETIME` from the last byte of `share_ready` being written, not from when the frame is queued. A call becomes outstanding when its declared body length is accepted. At expiry the computer accepts no new declarations. An already accepted body may finish within its own frame-assembly budget (§10), even after expiry; the computer processes it and writes its `share_result` before sending `bye {code:"fed_share_expired"}`. A declaration received at or after expiry gets no `share_result`. The phone closes with `bye {code:"fed_share_done"}` after its last result.
- §9 keepalive and staleness apply as on any session. Rotation does not (§3.5).
- **One share slot per peer key; the newest wins.** A new share session from a key that already has one replaces it, and the older one gets `bye {code:"fed_share_replaced"}`. Calls the older session admitted keep running to their recorded outcome (§8.10). A killed extension's leftover connection therefore can't block the app taking over.
- A share session changes nothing about the peer's ordinary session: it does not enter arbitration (§3.5), count toward the two-per-key cap, occupy or replace the ordinary session's slot, touch its recovery or catalog state, resize its §8.7 budget (the share hello's `max_in_flight` is ignored), or count toward its subscriptions. Closing a share session runs none of the ordinary close path: no dial backoff, no admission close, no partition handling.
- Revocation, key change, peer removal, suspension and shutdown close the share slot exactly as they close the ordinary session. A call already dispatched still runs to its true outcome and is recorded (§8.10).
- **Epoch binding.** A share session is bound to the serving-store epoch the computer's own hello announced (`ledger_epoch`, §8.8). If that epoch changes while the session is open (a restore), the computer closes the session; a call admitted under the old epoch is recorded against that epoch's store or reported ambiguous. The periodic epoch check does not block result delivery, expiry or close handling. If the check times out after `SHARE_STORE_BOUND`, the computer closes the share session.
- Opening a share session is limited only by the §3.4 per-source msg1 bucket; newest-wins and `SHARE_PERMITS_MAX` (§8.10) bound the rest. A computer SHOULD queue at least `SHARE_ACCEPT_QUEUE` authenticated connections per peer, so a share dial, an app redial and a rotation successor fit together. The queue fills before the hello is read, so this is headroom, not isolation.
- Before buffering a framed share body the computer reserves twice its declared length against `SHARE_PEER_BYTES_MAX`, shared across all share sessions and detached calls of that phone key. The pool is exactly 4 × `SHARE_FRAMED_BODY_MAX`; each reservation covers the raw body and its canonical copy. If room is unavailable it stops reading until room frees; this is backpressure, not a violation. The reservation lasts until the call ends, including on panic or replacement. The raw body is freed once its canonical body is built. Unframed bodies never wait on this pool. Ordinary calls use their own budget.
- While writing a `share_call` body, the phone MUST NOT apply an outbound-progress deadline shorter than 2 × `SHARE_STORE_BOUND` + `SHARE_DISPATCH_BOUND`, because the computer may withhold reads that long. The computer continues sending keepalives while it withholds reads.
- The phone normally switches sessions with nothing outstanding. After a drop its first call on the new session is a replay of the outstanding id, with identical head and payload. Replacement and close give no admission-timing promise; lookup resolves the id. After `in_progress` the phone waits at least `SHARE_STORE_BOUND + SHARE_DISPATCH_BOUND` before replaying. It MUST NOT start a large call close to the session's lifetime.

**Exposure (wire view).** A share call is allowed when its `(module, method)` is listed in the peer's expose profile under `share_operations` **and** passes the ordinary §8.3 exposure check for that peer. A phone without such a list may still make the few calls that a share sheet needs, if its pairing proved the genuine app and the running module declares them for phones. The full rule is in §8.10.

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

### 3.8 Computer pairing sessions

Two computers pair by comparing a six-digit code, one screen each. A code derived only from the static keys would let a cloud that swaps a key grind fresh keys offline until it finds a match. Nor can the handshake hash alone carry it: a man in the middle chooses its own ephemeral in each of the two handshakes it relays, after seeing the honest side's, and can grind until the codes agree. A computer pairing session therefore derives the code from a commit/reveal exchange: the dialer commits to a random nonce before it sees the acceptor's, so a man in the middle must commit before it learns what it would need to match, and gets one blind guess (10^-6) per run.

The `computer-pairing-v1` vectors (`test-vectors/computer-pairing-v1/`) are normative for the bytes of the derivations, the role rule and the frames below. Their state-machine cases describe the window rules for implementations to replay. A computer pairing session exists only to pin keys: it carries no `hello`, no catalog and no calls. Only computers run it; a phone pairs by §3.6.

- **Pattern and prologue.** `Noise_IK_25519_ChaChaPoly_BLAKE2s` (§3.1) with empty payloads, under the prologue `subc-fed/1 computer-pair` (ASCII, 24 bytes, no NUL) instead of §3.2's. Message 1 is exactly 96 bytes and message 2 exactly 48. The prologue keeps a pairing session from ever being taken for an ordinary one, in either direction: a message 1 made under one prologue fails the other's handshake.
- **The window.** An operator opens a window naming the other computer by its static key, picked from the account's signed device list.
  - **One at a time.** A computer has at most one computer pairing window. It has a single use and expires 5 minutes after it opens. Opening a new one ends the old one.
  - **What it admits.** Exactly one key, the named one, and only for a computer pairing session. Every other key still gets zero bytes (§3.3).
  - **What it grants.** Nothing by itself. The class is always `computer` and the peer gets no permission group; sharing is turned on separately.
  - **Who may open one.** Only a computer enrolled with the rendezvous service, with a signed account device list.
  - **Not itself.** A window naming this computer's own static key is refused when it is opened, and so is a message 1 carrying that key.
  - **What it pins at open.** The target key, the role it implies (below), the window's generation, and the id of the target's enrollment in the account as of opening. The target must be a live, non-tombstoned device. The grant compares against these (Confirmation). The enrollment id is what tells one sign-in of a device from the next. The supersession generation isn't compared: the account service also raises it when a device changes its addresses, its name or its capabilities ([rdv-wire](rdv-wire.md) §13a), which can happen at any moment of a pairing.
- **Who dials (frozen).** The computer whose static public key is lower, compared as unsigned bytes from the first, is the dialer (the Noise initiator, `I`); the other is the acceptor (`R`). Equal keys are the own-key case above and are refused. The role is computed once, from the pinned key, when the window opens, and both ends enforce it: a dialer answers every inbound computer pairing message 1 with zero bytes, and an acceptor never dials. The dialer dials the target's candidates (static and discovered direct addresses, and the relay, §2.0.1) until one attempt owns the window (rule 2 below), then stops. While a window is open, a relay grant is admitted for the key it names, as for a rostered peer.
  - A registry that lies to both computers can make both of them dialers, or both acceptors. That ends with no pairing, never a weaker one: the one-guess bound holds for every combination of roles.
- **Listener discipline.** The acceptor's listener is the ordinary one: §3.4's handshake deadline, half-open cap and per-source bucket apply, and failures count against the same per-source and global failure limiters as §3.6. A message 1 that §3.6 steps 1 and 2 both reject is tried once more, under the computer pairing prologue from a fresh Noise state, whether or not a computer pairing window is open. Every failure in the responder order below sends zero bytes and takes the same path, with no early exit that depends on whether a window is open or which key it names. Zero bytes isn't zero work: IK's DH is unavoidable, and the limits are the resource bound.
- **Responder order (normative).** For a message 1 under the computer pairing prologue, the acceptor:
  1. processes the **whole** of message 1, including the final payload tag and the low-order rejection of the initiator's static key (§13). Decrypting the static field alone proves nothing;
  2. checks that its open computer pairing window, in the acceptor role, names exactly that initiator key, that the key is not its own, and that the key is still a live, non-tombstoned device in the signed account device list;
  3. takes a **provisional hold** on the window: at most one hold per window at a time. The hold is released when the connection ends, or when §3.4's 10 s deadline from accept passes without a `pair_commit`. A message 1 from a relay pipe MAY wait, unanswered and only until that same deadline, for another connection's hold to end. The account service granted that pipe for the window's key, so nobody else can occupy the wait. The wait ends at once, with zero bytes, when the window is owned or has ended, and a newer grant's message 1 replaces one that still waits;
  4. only then sends message 2.

  Anything else gets zero bytes (§3.3). A hold is not a claim: it doesn't consume the window, and the window's generation and owner are unchanged when it lapses.
- **The claim waits for `pair_commit`.** IK message 1 is replayable (§3.1). Someone who recorded an earlier pairing message 1 from the named key can replay it and get message 2, which tells them that a window naming that key is open. They can't send `pair_commit`, which travels under the transport keys and needs the initiator's ephemeral private key, so their hold lapses. The window is claimed only when a transport-authenticated `pair_commit` arrives on the held session (rule 2). The remaining oracle, that a replay shows a window naming that key is open, is accepted.
- **Timeouts.** On the acceptor, §3.4's 10 s deadline runs from accept to the claim, so `pair_commit` must arrive within it. Confirmation has 120 s from the claim, and once more 120 s from the first yes: a side starts its clock anew when it sends or receives the first `pair_confirm {match:true}` of the attempt. A second one doesn't move it. The longer wait costs no security, because the one guess is over when the code is shown, but a person may need to type a password. A side from before this rule ends the attempt 120 s after the claim, with `fed_pairing_expired`. §3.5 (rotation, session age, message counts) doesn't apply, and neither side sends keepalives.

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
- **The grant is pinned.** It is one durable transaction. It compares what the window pinned (window generation, target key, enrollment id, expected roster version) and rechecks that the target is still a live account device. The enrollment id is the one in the account's list now; which one an older pairing that is over had stored doesn't matter, so two computers that both moved to another account can pair again. It stores the static key and both machine ids from this session's transcript, never a fresh registry lookup. A device removed, superseded or re-enrolled after message 2, or a window cancelled, replaced or unpaired, fails the grant however late a confirm arrives, and that side sends `bye {code:"fed_pairing_failed"}`. One change doesn't fail it: an introduction (§3.12) that paired the target after the window opened, if nothing else about the target changed since. The grant replaces that pairing with a new one, which a person confirmed and which has everything that the person allowed. A computer MAY also open a window for one that it has paired but holds back since its own store was restored (§3.12). The grant replaces that pairing under the same comparisons, also if the account's list ended the hold after the window opened.
- **`pairing_result`.** A side sends `{"type":"pairing_result","outcome":"granted"}` only after its grant has committed. It is informational: receiving one never causes a roster write. A side closes the transport once it has sent its own `pairing_result` and received the peer's `pairing_result` or `bye`, or at the confirmation deadline. Neither side sends a `bye` after its `pairing_result`.
- **Replacing a local pairing.** A transcript machine id is a claim, not proof
  that the peer is the old computer. Where another verified, paired computer
  holds the id, a grant MAY replace it only with the local operator's explicit
  yes naming that earlier pairing. The transaction verifies the named holder
  again and checks that it has no established session, then retires it and grants
  the new pairing together. No frame changes, and nothing about the old device
  is sent to the peer. Without that yes, or while the old computer is connected,
  the collision still refuses the grant.
- **What a confirm proves.** That the peer endpoint asserted match, not that a person there acted. The local operator's "yes" is the only consent the local grant rests on.
- **Ending without a grant.** These byes have no body and no `message`:
  - `bye {code:"fed_pairing_declined"}`: this side's operator answered "They don't match". It follows that side's `pair_confirm {match:false}`. A side that receives `pair_confirm {match:false}` grants nothing.
  - `bye {code:"fed_pairing_expired"}`: the operators didn't both answer within the confirmation deadline, or the window was replaced, cancelled or expired.
  - `bye {code:"fed_pairing_failed"}`: any other end. That covers a reveal that doesn't match `c`, an equal nonce, a frame refused under Strictness, lost ownership, a failed grant, and an operator answer that couldn't be collected.

  A transport that closes without one of these ends the attempt as failed.
- **Half-paired.** A crash or a lost frame after both operators answer can leave one computer holding the other while the other doesn't. That's an availability cost, not a bypass, because each side's grant still needed its own operator's yes. The fix is to unpair and pair again. The same holds after one computer's store was restored: the other one still has the pairing and opens no window for it, so its person unpairs this computer there first.

**Strictness (exception to §5's additive rule).** On a computer pairing session both directions are strict. The receiver ends the attempt, sends `bye {code:"fed_pairing_failed"}`, closes and grants nothing on any of these:
- a frame type other than the six above, including an unknown type, `hello`, `keepalive` and §3.6's `pairing_attestation`;
- a header with a missing or extra member, or a member outside its rule;
- a header over 512 bytes, or a nonzero `body_len`;
- a frame out of order, repeated, or in the wrong direction.

A session that never exchanged `hello` has no ordinary close codes, so a `bye` with `fed_goodbye`, `fed_rekey` or `fed_protocol_violation` is refused too. The four `pair_*` types are never ordinary or share traffic: on either, `pair_commit`, `pair_nonce`, `pair_reveal` and `pair_confirm` are protocol violations (§12), as `pairing_result` already is. New computer pairing vocabulary comes with a new prologue, never as an additive field.

### 3.9 Leaf bridges

This section applies only between computers whose ordinary session negotiated `leaf-bridge-v1` (§6).

A leaf bridge is a short-lived second session between two paired computers. It carries the bytes of a NATS leaf link from one computer's ck-bus to the hub computer's NATS server, which listens only on its own computer. The hub's TLS runs end to end inside the bridge and ck-bus pins its public key, so callosum never sees plaintext. Like a share session (§3.7) it is never arbitrated against the ordinary session, and it carries no catalog, call, ledger state or subscription.

Two roles take part, and they are separate from the Noise roles. The **bridging computer** is the one whose ck-bus asked for the bridge. The **hub computer** is the one the account's current hub choice names (§6 `hub`); it connects the bridge to its own leaf port. Either computer may be the Noise initiator. Bridge byte counts and close causes are recorded locally, never sent.

**Discovery.**
- A computer lists `leaf-bridge-v1` in its ordinary hellos to computers only. The feature is negotiated when both hellos list it. A computer opens a bridge, or sends `bridge_request`, only to a peer whose current ordinary session negotiated it. A computer that predates it never receives a bridge hello; it would refuse one anyway, with `bye {code:"fed_limits_unsupported"}` for an unknown `session_kind`.

**Who dials.** Either side may dial a direct candidate (§2.1, rdv-wire §6.5). Only the lower-key side may open a relay pipe, and only while it is signed in to an account; the service refuses a `relay_open` from the higher-key side (rdv-wire §6.6).
- **The bridging computer tries direct candidates first.** If none connects and the ordinary session is direct, it asks the hub to dial back, regardless of key order, and falls back to opening a relay pipe itself if permitted. If the ordinary session is relayed, it tries to open its own relay pipe first if permitted, then asks the hub if no pipe came up. It sends at most one `bridge_request` per open. When it dials, its hello carries `session_kind: "leaf_bridge"` and no `bridge_id`.
- **The hub computer dials on request.** The bridging computer sends `bridge_request {bridge_id}` on the ordinary session (`bridge_id` is 16 bytes from a cryptographically secure random generator, as 32 lowercase hex characters). If there is neither a direct address nor a relay pipe it can open, the hub refuses without admission. Otherwise it applies the admission rules below, then tries direct candidates regardless of key order, with a head start over a relay pipe it can open. It is the Noise initiator and its hello carries `session_kind: "leaf_bridge"` and that `bridge_id`. A refusal answers on the ordinary session with `bridge_refused {bridge_id, code}`, where `code` is `fed_bridge_unavailable` or `fed_busy`. A failed dial may also be answered with `bridge_refused` and `fed_bridge_unavailable`.

An older bridging computer can accept a matching bridge hello on either carrier, and an older hub still opens a relay on request when it can or refuses normally so the bridging computer can try its own relay if permitted.

**The bridge hello.**
- The dialer (always the Noise initiator) sends an ordinary §6 hello with `session_kind: "leaf_bridge"`, and MUST NOT include `connection_attempt_id`. The Noise responder sends its ordinary hello first, without waiting for the kind or the bridge id (§6). Neither side reads or stores the identity fields of a bridge hello (`machine_id`, `key_record`, `key_record_seen`, `hub`, `hub_detached`), and its limits and features negotiate nothing beyond the bridge.
- A bridge hello from the Noise responder is a protocol violation (§12). A bridge hello with `connection_attempt_id`, a `bridge_id` on a hello that is not a bridge hello, or a `bridge_id` that is not 32 lowercase hex characters gets `bye {code:"fed_limits_unsupported"}` (§6).

**Admission.**
- **On the hub computer, for a bridge hello without `bridge_id`, and for a `bridge_request`:** the peer is a verified, currently paired computer admitted for new sessions; this computer is the hub its own stored hub choice names; and it knows its leaf port. Otherwise `bye {code:"fed_bridge_unavailable"}` (or `bridge_refused` with that code) and close. The hub holds at most `BRIDGES_PER_PEER_MAX` bridges per peer, counting a requested bridge from admission until it ends, so a reconnecting leaf can overlap the bridge it replaces; one more gets `bye {code:"fed_busy"}` (or `bridge_refused` with that code).
- **On the bridging computer, for a bridge hello with `bridge_id`:** the sender is the current peer hub, and `bridge_id` names a pending `bridge_request` this computer sent to that sender, used at most once and no later than `BRIDGE_REQUEST_TTL` after it was sent. Anything else, including a replayed or expired id, or an id sent to a different peer, gets `bye {code:"fed_bridge_unavailable"}`.

For `bridge_request`, the hub also holds at most two
pending admissions per peer, counted separately from serving bridges. If either
limit is full, it sends `fed_busy` without reading the stored hub choice.

**Ready.** After both hellos, and after admission, the hub computer sends one `bridge_ready`. It then waits up to `BRIDGE_FIRST_BYTES_WAIT` for the first record that carries leaf bytes, and only then connects TCP to `127.0.0.1:<leaf_port>`, within `BRIDGE_LEAF_CONNECT`, writing those bytes first. A leaf port that refuses, or a leaf that sends nothing in time, closes the bridge. So the leaf link must speak first: ck-bus runs its leaf links TLS-first (`handshake_first` on the hub listener and the leaf remotes), so the leaf's ClientHello is the first byte, and nothing in plaintext crosses the bridge. The hub connects late because its leaf listener expects the leaf's TLS ClientHello within a short handshake timeout of the TCP connect, and the bridging computer's leaf may dial its loopback port several seconds after `bridge_ready`. Both dial paths are identical from here on, and a bridge's direction never changes.

**The switch to raw bytes.** Once either side has switched, no frame can be told apart from leaf bytes, so the switch is fenced on both sides:
- The hub computer sends nothing before `bridge_ready` except `bridge_ready` or a `bye`. `bridge_ready` is the last frame in its Noise transport record. After it, the hub sends only raw records.
- The bridging computer sends nothing before it has read `bridge_ready` except a `bye`, after which it closes; a `keepalive` from it in that window is a violation. It switches to raw only after reading the record that ends with `bridge_ready`. Bytes behind `bridge_ready` in that record are a violation.
- From the switch on, each Noise transport record's payload is opaque leaf bytes, written to the leaf connection in order as read. There are no frames at all: no `keepalive`, no `bye`. An empty record carries nothing. §9 keepalive and staleness do not apply; the leaf link's own pings keep it alive. The write-progress bound (`BRIDGE_WRITE_STALL`) finds a side that stops reading, but not one that is gone: the system's send buffer takes small writes for minutes. So when the ordinary session between the two computers ends because its peer fell silent (§9), each side that sees this SHOULD also end its bridges to that computer that have received nothing for as long as that session may be silent. A bridge that isn't silent for that long yet gets the rest of the time, and one that receives something stays.
- Either side's leaf connection closing closes the Noise transport, and the transport closing or failing closes the leaf connection at once, so ck-bus sees the drop without waiting on its pings.
- Each side reads one direction only as fast as the other side writes it: it reads the next record only once the previous one is written to the leaf in full, and reads the leaf again only once the previous record is written to the transport. So a bridge buffers at most one record each way.

**The bridging computer's local side.** ck-bus calls `callosum.leaf_bridge_open {fingerprint}` (push-wire, local management). Callosum refuses unless the fingerprint is the current `peer` hub and its ordinary session negotiated `leaf-bridge-v1`. It tries direct candidates first, then a request for the hub to dial back or an eligible relay pipe in the order described under **Who dials**, and answers `{port}` only after `bridge_ready`, so a failed bridge is a typed error to ck-bus, never a dead socket. It then listens on `127.0.0.1:<port>`, accepts exactly one connection within `BRIDGE_ACCEPT_WINDOW`, closes the listener, and joins that connection to the bridge. No connection within the window closes the bridge.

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
Neither carrying bytes nor releasing a serving slot waits for those writes.

The `leaf-bridge-v1` vectors (`test-vectors/leaf-bridge-v1/`) are normative for the bridge hello rules, the three headers, the pre-ready rules, and the `leaf_bridge_open` reply and refusal bodies.

### 3.10 Remote pairing

The control frames in this section require both computers to negotiate `remote-pair-v1` (§6).

The new device **D** (a phone or desktop app) pairs with a target computer **T**. A computer **C**, already paired with T, supplies the second screen and confirms on T's behalf. The person starts on D, selecting T by name, platform and short fingerprint from the signed account device list. The person then selects D and T on C. Remote pairing is neither QR pairing (§3.6) nor computer pairing (§3.8). Its two standalone Noise session purposes carry no `hello`, catalog, call, or keepalive. The `remote-pairing-v1` vectors pin the derivation bytes and closed headers and supply state cases for implementers.

**Authority to confirm.** The permission is per direction and defaults off. While pairing two computers (§3.8), each computer can ask its own operator, independently of the mandatory codes-match answer, whether the other computer may confirm new phones and desktops for it. An explicit yes grants both classes; no answer grants neither. The question that the operator confirms names this permission, the sign-ins and keys that the first app may then use (§3.10, vault hold), and that an app may then confirm things here (§3.10, vouching for an approval key). This optional answer is carried only with the local operator's answer into the local durable grant transaction, where it is stored against that peer's new pairing generation. There is no new §3.8 frame, field, or transcript input: the published `computer-pairing-v1.*` wire stays unchanged. Neither a peer's answer nor its `pair_confirm` can grant this permission locally.

An upgrade does not change the permission of an existing pairing. T's operator may change it later using a confirmation prompt on T, independently for each class. T clears it on unpair or re-pair and never inherits an old answer. T's `devices_read` lists the enabled permissions and pairings each confirmer confirmed; revocation stops new confirmations but does not remove devices already paired. C learns it is not allowed for a class from `remote_pair_open`'s `fed_not_allowed` refusal. A later version could add an advisory hint for C's picker.

The separate `computer` class is for introductions (§3.12), not for these remote
pairing frames. A new computer-to-computer pairing from an addition with a code
([add-computer-wire](add-computer-wire.md)) can grant that class in both directions.
It doesn't turn on `phone` or change the rules for the computer's own app.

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
2. D is a live, approved device in T's signed account registry, not removed or superseded, and D and T have different keys. At grant, D's enrollment id still matches the one pinned at open; a supersession generation that has risen since doesn't matter (§3.8).
3. `phone` requires an `ios` or `android` account-record platform; `app` requires a `macos`, `windows` or `linux` record without the `fed-serve` capability. These case-sensitive strings are enrollment claims, not hardware proofs. D's hello or frames cannot choose its roster class.
4. T captures the current remote-pairing profile for the class, if any, as the initial assignment. No assignment is required to open. At grant the profile and its contents must still match, including when both are absent. An assignment that appeared, disappeared or changed after open causes a post-open `fed_class_not_allowed` refusal; start a new attempt. The account, class and confirmer checks above still apply.

At open, T mints a fresh 16-byte id from the operating system's cryptographically secure random number generator and assigns a generation that is not reused for the window slot. It binds the id/generation to the current C key and pairing generation, opening session, D key and enrollment id, class, profile and expected roster version. T answers `opened` only after successfully opening the window. A window is usable for at most 120 s from open, not from the handshake or from display of the code. T allows one active window per (C, T) and one per D key across all C. Open, held and owned windows all count until they end. An open never replaces one in progress. In addition, T permits five successful opens per C key in a rolling hour, counted durably across restarts. An open reserves its slot before T replies; refusals do not count and a confirmed crossed-leg failure releases the slot. The optional `retry_after_s` is the wait to the next available hourly slot, rounded up to whole seconds in [1, 3600]. A well-formed confirm for a non-live or different binding (wrong id, generation or transcript, or no live matching code) is ignored, not a violation. The first matching decision wins; duplicate or conflicting later confirms change nothing. C may send `cancel` after `opened`, even before there is a code; a cancel affects only the matching live window on the opening session. The first terminal transition wins, so a late confirm cannot undo a cancellation or decline, and a late cancel cannot undo a grant. T's well-formed stale or repeated frames crossing C's messages are likewise ignored, without reviving a window or showing another prompt. These race rules do not relax header, scope or direction validation.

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
| `fed_class_not_allowed` | the requested class does not match D's account record; after open, also used if the profile selection no longer matches the open binding |

**Noise and roles (D ↔ T).** Use `Noise_IK_25519_ChaChaPoly_BLAKE2s` (§3.1) with empty payloads (message 1: 96 bytes; message 2: 48 bytes). The ceremony prologue is the ASCII `ck-remote-pair/v1` followed by one mode byte, with no separator or terminator:

| Mode byte | Path | Initiator (I) | Responder (R) |
|---|---|---|---|
| `00` | direct | D | T |
| `01` | relay, D's static key is lower | D | T |
| `02` | relay, T's static key is lower | T | D |

Key order is unsigned, lexicographic over the 32 raw bytes; equal keys are refused. Only the lower key may open the relay pipe, with a standalone rendezvous `relay_open` (rdv-wire §6.6), correlated by the `of_seq` on its grant; `connect_request` plays no part. D's direct leg dials T's candidates from T's signed registry mirror. The side that receives the unsolicited grant (side b) redeems it only for an active attempt naming the opener (a live window on T, a pending start on D) and otherwise refuses with zero bytes. If T is lower, it starts its relay leg (mode `02`) only if no direct message 1 from D authenticated within 3 s of the open. D takes an inbound pairing pipe only for a pending attempt naming that T. A side holding an authenticated direct leg drops its relay leg before claiming. A rare remaining split ownership across two authenticated legs ends the attempt without a grant; that open is not charged to C's hourly quota. D does not know the window before the handshake; T sends it inside Noise. The prologue binds the carrier and roles but does not include keys: IK includes the responder static key as a pre-message and mixes the initiator static into message 1. Both keys enter the final handshake hash. A direct listener can therefore try one fresh Noise state per purpose without knowing or searching candidate keys and without a new preamble.

A relay grant carries no purpose. On T, a side-b grant from D can be for an ordinary reconnect, a mode `01` ceremony, or a mode `01` status lookup. T redeems it only when one of those purposes admits D and tries message 1 under a fresh prologue for each permitted purpose. While T shows a QR code that D may use, the grant can also be for a QR pairing, which T tries last (§3.6). T hands off to the purpose that authenticates and closes with zero bytes if none does. The same demultiplexing applies to direct connections: T tries the ceremony only while it has a live remote window, and status only while it has an unexpired receipt. Ordinary and §3.10 together take at most three trials per carrier inside the handshake deadline, separate from the §3.6 trial and the direct §3.8 trial.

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
| D → T | `{"type":"pairing_attestation","format":"android-key-attestation","chain":["<base64url>","<base64url>"]}` (the Android form of that proof) |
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

**Attestation and confirmations.** A phone may send `pairing_attestation` in D's slot immediately after the reveal (sending or receiving it, depending on role), before D displays its code or sends its match. T can send C the code as soon as the reveal is complete; it MUST process any proof before accepting D's match. Use §3.6's offline App Attest verification with `clientDataHash = SHA-256(SHA-256("ck-remote-pair-attest-v1" ‖ h))`, i.e. this session's handshake hash and a distinct domain. The slot permits at most one `pairing_attestation`, even if its base64 or proof verification fails. Missing proof or base64/verification failure in an otherwise well-formed attestation earns no mark and does not fail pairing. Invalid strict JSON, unknown type, missing/extra/wrongly typed members, an oversized header or a nonzero body in the slot is a violation, not a bad proof. A malformed match is likewise a violation and cannot be mistaken for bad proof. A second attestation, an attestation out of order or an attestation from an app is a violation.

The slot also takes the Android form, with exactly `type`, `format` and `chain`. `format` is `android-key-attestation`, and `chain` is an array of strings, the unpadded base64url DER certificates of Android Key Attestation, leaf first. The key is created with the attestation challenge `SHA-256("ck-remote-pair-attest-v1" ‖ h)`, one hash and not two. The computer checks it as in §3.6, with that challenge, and records the result at grant. A proof that is waiting or refused doesn't fail the pairing, and neither does an empty `chain`, one with more than 10 certificates or one with invalid base64: they use up the slot and earn no mark. Another `format`, a `chain` of another JSON type, and a missing or extra member are violations. A computer from before this form was added (Appendix A, "Android proof form") ends the ceremony when it gets one, because its slot takes only the App Attest members.

The release-build mark, when verified, is recorded only at grant and appears in T's `devices_read`, not in C's prompt.

C builds the confirmation prompt from the immutable selected devices and opened window, not caller-supplied prompt text. It shows the code, D's name, platform and short fingerprint, T's name, and the access category: standard phone access or standard desktop app access on T. For a phone, say that it needs a confirmation on T to use sign-ins and keys; for a desktop app, say that it may need one, because T doesn't tell C whether its pairing with C already allowed them. C neither lists individual operations nor receives a profile id or descriptor. Use the system confirmation prompt; typed confirmation is only for a platform without one. Cancellation, timeout or loss of the prompt is decline, not consent. On D, show the independently computed code (never an echo), the class, the name of T that the person selected, and the confirmer name bound into the window. D's protection against a fake T is the person's comparison with the genuine C screen. D's user must see the matching code on C before answering match; an assertion by T is not a substitute for that comparison.

C sends one `remote_pair_confirm` for the exact live `(window_id, generation, transcript_hash)` received in `remote_pair_code` on the opening session. The decision is `confirm` or `decline`. D sends one `remote_pair_match` after the reveal and optional proof, with a JSON boolean; a negative answer grants nothing. T can receive the two answers in either order. The affirmative frames assert each endpoint's local decision; a `granted` alone does not prove to D that a person compared the codes.

**Grant and phone vault hold.** T grants only when C and D both confirm for the same live attempt. Under the profile-writer lock, a profile entry written for the grant remains pending and cannot authorize access until the roster commit. T clears the pending marker after commit or removes the pending entry on refusal. T rechecks that it still owns the window at the claimed generation, that the window is durably marked consumed, and that the deadline has not passed. It authenticates D's handshake key against the pinned key, and repeats the open checks, including C's pairing generation, D's enrollment/supersession coordinates, the bound class/profile and expected roster version. On any mismatch, nothing grants. In one durable transaction, T writes the verified roster row under the class profile with a new pairing id (a D that is paired and verified on T at this moment keeps its permission group and what was switched off for it, because nobody on T is asked; after an unpairing or a removal it starts afresh), then an audit row naming C, then the granted receipt for that pairing id. When re-pairing, T deletes prior receipts for D in the same transaction before storing the new receipt. Only after commit does T send `granted`, using its authenticated T key, and post a notice on T naming the paired device and C. D pins only after its own local match for this attempt **and** `granted`, and only if `target_key` is the T key authenticated by the handshake. An early or wrong-key `granted` never pins.

A remotely paired phone or app has a separate per-peer hold on `PHONE_VAULT_OPERATIONS`. The catalog omits held operations, and the final dispatch fence refuses them with `fed_not_exposed`. When the fence reads the hold as set, that error body also carries `detail: {"reason": "vault_hold"}` and its `message` is a plain sentence that a person at this computer must allow the device first. If the fence cannot read the hold (a store, lock or task failure) it still fails closed with `fed_not_exposed` and no `detail`. Older computers send no `detail` either, so a reader MUST NOT require it and MUST treat its absence as plain `fed_not_exposed`; the code's non-execution and retry disposition is unchanged either way. Only a request started on T itself (T's desktop app or `ck callosum`) and confirmed by a person clears the hold; C's consent and App Attest cannot clear it. The person can answer that question on T or on any device whose approval key T has accepted, including the held device itself. The one exception is an app whose vault access T's operator already confirmed while pairing T with C (§3.8): if that question named the sign-ins and keys, the first app that C confirms within ten minutes after that pairing starts without the hold. T keeps this in memory only, bound to C's key and to that pairing; a restart of T, an unpair, a new pairing with C or a withdrawn permission ends it. `devices_read` on T marks held peers. A phone or app paired by QR on T does not get this hold. On upgrade, existing remote app grants also start held because they have never had this confirmation.

**Vouching for a desktop approval key.** After a person confirms on computer A,
A may vouch for a desktop app D's hardware approval key on computer B. The two
frames below have no body and use the same ordinary computer session control path
as remote pairing. Both hellos must offer `approval-key-v1`; neither a share
session nor a session from a peer other than a current verified computer may send
these frames. Receiving one in either case is a protocol violation.

```json
{"type":"approval_key_vouch","request_id":"<32 hex>","device_key":"<64 hex>","approval_key":"<base64>"}
{"type":"approval_key_result","request_id":"<32 hex>","outcome":"refused","reason":"not_allowed"}
{"type":"approval_key_result","request_id":"<32 hex>","outcome":"registered","fingerprint":"<64 lowercase hex>","pairing_id":"<id>"}
```

Both headers reject additional fields. `device_key` is D's static key, and
`approval_key` is standard base64 of either the 65-byte uncompressed SEC1 P-256
point or a canonical X.509 SubjectPublicKeyInfo (SPKI) DER RSA key. The RSA key
must use exactly `rsaEncryption` with explicit NULL parameters, a 2048-bit
modulus with its top bit set, and public exponent 65537. Re-encoding must give
the same bytes, including the DER public key inside the SPKI BIT STRING.

A sends an RSA vouch only when both hellos also offer `approval-key-rsa-v1`.
A receiver that implements RSA closes the session as a protocol violation if
it receives a well-formed RSA vouch without that feature negotiated. A legacy
receiver only understands the 65-byte SEC1 form and would return `bad_key`.
Malformed keys still receive `bad_key` from an otherwise eligible vouch.
B may record either form only when A's current remote-pair allow state includes
`app` and D is a current verified roster `app`. While D has no
key on B, that is enough, however D came to B: the app can run on A although
another computer added it, and an answer needs D's own connection as well as the
key. If D has a key on B, A must be the computer that added D to B, or must have
vouched for that key. Everything else is `not_allowed`, also with a malformed key:
a computer that may add apps must not replace the key that another one's app uses.
A refused result includes just `reason` (`not_allowed`,
`not_paired` or `bad_key`); a successful result includes just `fingerprint`
(SHA-256 of the decoded SEC1 or DER bytes) and `pairing_id` in addition to the common fields.
Successful outcomes are `registered`, `already_registered` (the same key) and
`replaced`. The `request_id` matches the vouch on that session. B commits the
key and its audit row together before replying. Re-pairing or unpairing D drops
the key, and so does D's removal from the account. A vouch does not attest D's
later sessions or give them a `build_class`. B asks its operator nothing at that
moment. The question with which A got the permission for apps already said that
such an app can confirm things on B.

**A computer's own Alfonso.** In an ordinary session between two verified
computers whose hellos both list `own-app-key-v1`, each sends the current state
of its own Alfonso's approval key after hello, and again when it registers,
replaces, or removes the key. Neither a phone nor any other kind of session uses
these bodyless frames. Their headers are closed:

```json
{"type":"own_app_key","approval_key":"<base64>"}
{"type":"own_app_key"}
{"type":"own_app_key_result","outcome":"kept"}
{"type":"own_app_key_result","outcome":"none"}
{"type":"own_app_key_result","outcome":"refused","reason":"not_allowed"}
```

The approval key is in the same form as in `approval_key_vouch`. Send RSA only
with `approval-key-rsa-v1` negotiated; otherwise send the state without a key
so that a prior key stops counting. A well-formed RSA key without that feature
is a protocol violation. Absence of `approval_key` ends the key. B checks A's
verified computer pairing and current permission to add apps in the same
transaction that takes or ends the key. Without the permission the reason is
`not_allowed`; a malformed key or a key that is also a second key is `bad_key`.
Only `refused` carries `reason`. There is no request id or device key: the
session identifies the computer, and the frame gives its full state.

A sends the frame only after the hello and when its key changes. So if a person
on B gives A the permission later, B takes the state that it heard last on this
session, and sends another `own_app_key_result` for it.

B stores the key separately from keys for answers. It counts only for shared
records. A pairing ending, A leaving the account, permission being switched off,
or A sending no key ends it, just as a removed device's key ends for records:
previously accepted grants stay until revoked and removals and denies still count.
If the key is also the counting key of a device paired to B, that binding
remains separate and still serves answers from the device's own session.
[Production frame samples](../test-vectors/own-app-key-v1/frames.json) cover
both key forms and the result shapes.

**After the computer that added a device is gone.** Here A is the
computer that added an app or phone, and B the computer that it was added to. The
app or phone is paired with B in its own right. Unpairing A on B, or withdrawing
A's permission, ends neither that pairing nor the approval key registered for it:
the app or phone keeps its access and goes on answering what B asks. B therefore
names the devices that A added when a person unpairs A, so that the person can
unpair them too. Settings that a device signs for every computer of the account
are stricter: B accepts them from a vouched key only while the computer that
vouched for it is verified on B and has the permission for apps.

**Half-paired and status.** If D recorded its match but lost the result, it remains unpinned and may keep only the attempt's id, generation, transcript hash, authenticated T key and its own match. This is a lookup receipt, never resumable ceremony state or nonces. D does not keep a receipt after a ceremony `not_granted` or `bye`; it deletes an existing receipt on a status `not_granted`. D offers **Check status** separately while holding a receipt. **Start pairing** always supersedes and deletes any old receipt before starting, regardless of status availability.

T keys each terminal receipt by `(D key, window id, generation)` and retains it for 24 h from the attempt's end. A later open cannot overwrite a granted receipt. Unpairing, tombstoning or re-pairing D deletes D's existing receipts. When a grant receipt exists, a status result can be `granted` only while D's current roster row still has the pairing id that grant created. A failed attempt with no transcript can never yield a granted receipt. A query never writes or replays a grant or changes any roster row.

The status prologue is ASCII `ck-remote-pair-status/v1` plus the same mode byte. D initiates a direct connection or opens a relay if its key is lower; mode `02` is not legal for status. If T is lower and no direct path works, status is unavailable. D stays unpinned and tells the person; recovery is a new remote pairing from C. If a row already exists on T, that ceremony is a re-pair with a new pairing id and the same class and grant rules. A later version could add a status trigger for a relay opened by T.

T fully authenticates message 1 as above. Only a D key with an unexpired receipt and no concurrent status session can get message 2. A replayed message 1 can therefore reveal that some unexpired receipt exists for D, but not its outcome. T allows at most one concurrent status session per D key; the session must receive its first request within 5 s after the handshake, or closes. The per-D 60 s rate is charged only on a well-formed, transport-authenticated status request (including a lookup miss), not on message 1 or message 2. A request inside the interval closes without a result. After the handshake, D sends one `{"type":"remote_pair_status","window_id":"<id>","generation":"<g>","transcript_hash":"<hash>"}`; T replies with one `remote_pair_result` of the same shape as in the ceremony, then closes. Only an unexpired receipt matching the authenticated D key and all three request fields can yield its saved result. A mismatch, or a saved grant whose pairing id is no longer present on D's roster row, gives `not_granted`. The status session has no binding, commitment, code, byes, or other frames, and writes no pairing state. D accepts a status `granted` only for the exact queried attempt with its own recorded match for that transcript, and when the payload key equals both the key authenticated in the status handshake and its saved T key.

**Closed encoding and violations.** All shown headers have exactly the members shown, except the explicitly optional hourly retry hint. All are §5.0 strict JSON, with `body_len` zero. Keys, hashes, commitment and nonces are exactly 64 lowercase hex characters; `window_id` is 32 lowercase hex characters; `generation` is a canonical decimal string for a positive u64 (no sign or leading zeros). `class` is `phone` or `app`; `confirmer_name` is a nonblank string of at most 80 Unicode scalar values. Display-safe names exclude the Unicode 16.0 general categories Control (`Cc`), Format (`Cf`), Line Separator (`Zl`) and Paragraph Separator (`Zp`), every `Default_Ignorable_Code_Point`, and U+2800. Do not normalize or silently rewrite a received name. The optional attestation strings are unpadded base64url, with a 32-byte decoded `key_id`; the Android form is described under "Attestation and confirmations". A sender uses the member order shown and no whitespace. It emits non-ASCII as literal UTF-8 and escapes only `"` and `\` in strings. A receiver accepts any valid JSON escaping, member order and JSON whitespace; hashes use the decoded UTF-8 bytes.

The D↔T streaming decoder refuses a header length over 1024 bytes before buffering the header, except at T's one optional phone attestation slot. Only `pairing_attestation` may use up to 16 KiB in that slot; match and bye still have the 1024-byte cap. Once a frame occupies the slot, the decoder restores the 1024-byte ceiling for all remaining frames. The ordinary C↔T frames use the normal §5 header limit. Wrong scope/direction, unknown type, invalid schema or nonzero body is a violation (§12); on D↔T a duplicate or out-of-order frame is also a violation. The only proof-specific exceptions are base64 or verification failure in an otherwise valid attestation, and an Android `chain` with no certificate or too many. In a ceremony, close and grant nothing on a violation; after binding a side may send `bye {code:"fed_pairing_failed"}` before closing. A status violation closes without granting or pinning. C↔T violations follow §12's ordinary-session close. New vocabulary requires a new feature or Noise purpose/version, not an extra member.

#### Confirming several computers at once

In this flow C is an introducer for computers it has verified and paired with.
D MUST already have one of these authenticated channels to C:

- **(a) The trusted desktop app on C.** Callosum declares `operator-app/v1`.
  The local route MUST have the daemon-set `operator_app: alfonso-desktop`
  stamp; neither `Principal::Direct` alone nor any request-body field can
  provide it. D supplies its own static key over this route. C checks that key
  is a live, approved account device meeting the `app` preconditions above.
  On each `offer_*` call C requires both the stamp and the capability from the
  app's own `batch_open` reply. C draws 32 fresh capability bytes from the
  operating system's cryptographically secure random number generator and
  returns them only in `batch_open`. The stamp alone does not distinguish app
  instances. On Linux the daemon stamps only an app that it trusts and started
  itself, so an app without the stamp uses (b). Do not enable case (a) until the
  daemon tests that direct callers (including the `ck` command line) and
  untrusted builds cannot get the stamp and a body field cannot confer it.
- **(b) A phone or desktop app already paired with C.** D uses its live pinned
  ordinary D↔C session from a verified pairing (QR or §3.10 with another
  confirmer). Only a current `phone` or `app` peer is eligible. C binds the
  offer to D's authenticated Noise key, roster pairing generation and exact
  session, and takes D's class from that roster row. This is a hard class rule,
  not a profile entry. Account membership alone does not qualify.

The two owner forms do not fall back to each other. Check the owner at
dispatch and again on every watch delivery. The local `batch_*` operations in
push-wire's **Local remote pairing** section are never federated.

**Selection, prompt and readiness.** Instead of starting one ceremony on D
with a T chosen from the account list, start with C's frozen list of at most
16 candidates: current verified `computer` peers with a pinned session that
negotiated `remote-pair-v1`. C does not track D's pins on other computers:
C offers the eligible computers up to the cap, and D excludes what it
already holds when accepting.
Bind each child to the batch, D's key and class, T's key and pairing generation,
and the exact C↔T session. C uses one arbiter for single and batch attempts:
at most one open attempt (single or batch) for D, and at most three batch
confirmation requests per D per hour, including full reviews.

Before offering the batch or sending anything to a T, C MUST obtain one
system-prompt approval, one full review approval, or, for a list that fits the
prompt in case (b) on a platform without a system prompt, the typed confirmation
specified in push-wire's **Local batch management on C**.
Build the confirmation from C's own records, not caller
text. Name D with its short fingerprint and every T by name, adding a T's short
fingerprint if two targets have the same name. Say that each T gives its
standard access for D's class. When no targets are available, say so and omit
the sentence about sign-ins and keys. For a phone with targets, say that each T still has to confirm
sign-ins and keys; for an app, that it may have to, because T doesn't tell C
whether its pairing with C already allowed them. An
unavailable, cancelled, lost or timed-out prompt outside that typed-confirmation
flow declines the batch without
opening any child. Approval covers only the named list or a subset, never
additions or substitutions.
If the complete summary exceeds the daemon's 200 Unicode scalar limit, C MUST
use the daemon's full review in Alfonso, naming every T in order and showing
each T's short fingerprint. If the daemon does not support reviews or reports
no available viewer on C or a paired device, C refuses `batch_open` with
`fed_prompt_too_long` without prompting, offering a batch, or opening any child.
C does not truncate or split the list or use typed confirmation in this case.
Once requested, only a confirmed review approves the batch; a refusal (including
a viewer becoming unavailable), expiry or lost reply declines it. If the batch
or calling route ends before an answer, C withdraws the pending review.

In (a), the person may have approved already: with the yes to a computer pairing
(§3.8) whose question on C also named this app (push-wire.md, "One question for a
computer and Alfonso"). C then asks nothing, and the list is exactly the one
computer of that pairing.

After approval, C offers the frozen list. In (a), the app MUST accept only the
batch tied to the fresh one-use `request_id` from the user's press; `batch_open`
echoes that id. In (b), D shows an accept card listing the computers and waits
for the person's acceptance. In both cases D MUST use only the intersection of
C's offered keys and D's own signed registry mirror's live account computer
keys. Display names come from D's own signed row, not C's display strings, and
D computes the short fingerprint from the key. If there is no matching row,
D identifies the failed key by the short fingerprint it computed. D MAY also
show C's `name` for that key, but only worded as C's claim, for example:
'"mac-studio" offered "studio-pc" (key a1b2c3d4), but your account's list
doesn't show that key, so it was left out.' D MUST NOT show that name without
the fingerprint, and MUST leave out a name that is not display-safe (as defined
under "Closed encoding and violations" above) or contains U+0022. An offered
key not in the intersection ends `key_disagrees`; both D and C raise a
security alert. This requires both C's introduction and the registry's key
even though D trusts C as an introducer.

An offer expires 120 seconds after approval if D has not accepted; time in which
C slept counts, as it does for the approval and for each window. The batch
ends `cancelled`; unopened children are `skipped` with `fed_pairing_expired`.
C retains ended batches in memory for 10 minutes for late local watchers.
Cleanup does not interrupt an attached watch.

At pending-start allocation, D MUST exclude any target it already pins or
for which it holds a half-pair receipt awaiting Check status. Both are
`already_paired` for this batch; do not invoke ordinary Start or delete the
receipt. Re-pairing a target D knows remains a single-computer operation. If
only T still has a roster row, T can re-pair under the unchanged grant rules.
D creates one §3.10 pending start naming each accepted key **before** sending
`offer_accept`. C sends `remote_pair_open` only for those accepted keys, only
after accept, on their bound sessions. An open refusal leaves the child
`skipped` with its §3.10 code; a missing session uses `fed_target_unavailable`.
This order makes D ready for
the inbound mode `02` relay even when a lower-key T is relay-only. D still
dials candidates from its own registry mirror and authenticates only the
offered key.

**A removal ends D's pairing.** A computer that is removed from the account
forgets its paired devices. So when D takes in a removal (tombstone) of a
computer from the account's signed list, it MUST, in the same transaction,
delete the key it pins for that computer, the machine name bound to it, and
any pending start, claim or half-pair receipt for it. A later entry with
`reenrolled_after_tombstone` and a higher `supersession_generation` lifts the
removal (`rdv-wire.md` §13a), but the pairing doesn't come back: such a
computer isn't `already_paired`, and the person pairs again. A removal ends the
pairing when D first takes it in, also if the newer entry arrived before it. A
redelivery of a removal that D has stored changes nothing, so it can't end a
newer pairing. D MUST keep its record of changes sent to that computer,
because a change that is still open must never be reported as not run. When D
itself was removed from the account, every computer has ended its half, so D
MUST forget all its saved computers before it joins again.

**Comparison and match.** D checks the window names C's static key (from the
case-(a) `batch_open` reply or case-(b) pinned session) and D's own class.
Both sides still perform the full §3.10 exchange. Neither D nor C displays
the six-digit code in batch mode. Its derivation, the optional attestation
slot and order, and T's `remote_pair_code` including its code are unchanged.
D reports its full transcript hash after the exchange and optional proof.

C accepts T's `remote_pair_code` only for the child bound to that T's pinned
session, `window_id` and `generation`. Before latching a D report, C checks
the batch owner, the accepted and live child for `target_key`, and the same
window id and generation received from T for that child. A stale or foreign
frame or report cannot populate either latch. The first valid report wins.
C compares only the two full hashes for this binding. On equality, C sends
`remote_pair_confirm` with `decision: "confirm"` for the exact live attempt
under the batch's consent. It publishes the `matched` verdict on D's watch
only. This verdict echoes D's latched digest, never T's. On inequality, C
sends `remote_pair_cancel`, ends that child `mismatch`, and C and D alert the
user that the connection to that T may have been intercepted. No digest is
exposed for the mismatch; other children continue. If D does not report
before the window deadline, C cancels the window and marks the child `expired`.

In place of a person's code comparison, before sending `remote_pair_match`
with `match: true` D MUST have all of: its accepted pending start naming T;
the authenticated T key equal to the offered key; a window naming C and D's
own class; the completed, consumed exchange; and C's `matched` verdict for
the exact batch, target key, window id, generation and D transcript hash for
that start. D durably records its own match before sending `match: true`.
D pins only after that local match and a D↔T `granted` whose payload key equals
both the authenticated T key and the offered key. An early right-key grant,
a verdict alone or a watch summary never pins. Bind `machine_id` only from
T's `granted`, with the pin, never from C or the offer. Keep receipts per
target: parallel starts cannot delete each other's receipts. If D loses the
grant result after recording its match, it remains unpinned and retains that
target's receipt for Check status. It does not start again automatically.

**Session loss and results.** Loss or rotation of C↔T ends that child, just as
in the single-computer flow. Loss of D's channel to C ends all unconfirmed
children; C cancels their open windows. An opened, unconfirmed child lost to
cancellation or session loss is `expired` with `fed_pairing_expired`. Nothing
resumes on a successor session or after restart. A grant is never rolled back
by another child's failure, cancellation, or session loss. Both watches show
only what C observed: `granted` means T sent C `done: granted`, not that D
pinned; `result_unknown` means C confirmed but did not observe a terminal
result from T. D reports a lost D↔T result locally even when C saw a grant.

The D↔T and C↔T frames, their order, and T's checks do not change. A computer
that implements single-computer §3.10 can be a T without an update. The
single-computer flow keeps its codes and its existing start and receipt rules.

**D's operations on C.** The following table gives case-(b) params. Case (a)
adds exactly one `capability` member to each of these objects. No case-(b)
request carries `capability`. Replies are the same in both cases.

| Operation | Params | Successful reply |
|---|---|---|
| `callosum.remote_pairing_offer_watch` | `{}` | Stream of D watch objects below, ending with `ended` if still admitted. No idle or pre-consent object. |
| `callosum.remote_pairing_offer_accept` | `{batch_id, targets: [<key>], excluded: [{target_key, reason}]}` | `{}` |
| `callosum.remote_pairing_offer_report` | `{batch_id, target_key, window_id, generation, transcript_hash}` | `{}`; any verdict travels on the watch. |

Case (a) uses the local management route. In (b), advertise these three
Callosum-owned operations only to `phone` and `app` peers. `offer_watch` has
`delivery: "watch"` and uses §8.9 `subscribe` and `notice`; D's session MUST
negotiate `subscribe-v1`. `offer_accept` and `offer_report` are mutating
management operations in the catalog and use §8.1 calls and the ordinary
§8.8 exactly-once ledger. Only for these three operations, the hard class and
owner rule is checked before, and instead of, profile exposure. A profile
cannot grant or deny these operations. The other transport gates still apply,
including the live-catalog mutability check, dispatch fence and ledger quotas.
The local `batch_*` operations remain on the never-federate list.

Accept MUST account for every offered key exactly once across `targets` and
`excluded`, which are both required arrays. An empty `targets` is valid.
`reason` is exactly `key_disagrees`, `already_paired` or `declined`; that is
also the excluded child's state in both watches. Apply `key_disagrees` and
`already_paired` before considering the person's choice. Use `declined` only
for otherwise eligible computers the person unticked or when the person
declines the whole offer. A declined child does not raise an alert, and a
decline never suppresses a `key_disagrees` alert. If the partition
leaves no target to open, the batch ends immediately with outcome `declined`.
No child is opened on a malformed accept. Accept and report are idempotent;
the first valid answer wins. A
well-formed report for an owned batch with a nonmatching or non-live child is
ignored with `{}` and cannot poison the latch. A watch exposes only its own
batch and no pre-consent state or private refusal details.

All three operations refuse with `fed_bad_request` for an
invalid params object (including an accept that does not partition the frozen
offer) or `fed_not_authorized` for an ineligible route or owner credential.
Accept and report also refuse with `fed_pairing_not_found` for an unknown or
inaccessible batch named by id. Do not reveal whether an inaccessible id
exists. These are operation refusals, not new transport refusal codes. A
case-(b) watch can wait for an offer without emitting a state.

**State objects for both watches.** The common required members are
`batch_id`, `state`, `device` and `targets`. `device` has exactly
`{fingerprint, name, class}`; `class` is `phone` or `app`. `state` is
`confirming`, `offered`, `pairing` or `ended`. `confirming` is local to C.
`outcome` is required on `ended` only, and is exactly `completed`, `declined`
or `cancelled`. D's watch shows `declined` only when there were no targets to
open after acceptance; it cannot see a batch whose prompt was declined. A
prompt decline leaves unopened children `skipped` with `fed_pairing_declined`;
a cancellation before open
leaves them `skipped` with `fed_pairing_expired`. `completed` does not mean
every child granted.

Each target has required `{fingerprint, name, target_key, state}`. Its state
is exactly `waiting`, `skipped`, `opened`, `matched`, `granted`, `not_granted`,
`expired`, `mismatch`, `key_disagrees`, `already_paired`, `declined` or `result_unknown`.
`code` is required on `skipped`, `not_granted` and `expired` only. It is one
of the eight §3.10 refusal codes above or `fed_pairing_failed` when the
ceremony failed without a more specific code; `expired` uses
`fed_pairing_expired`. No refusal detail is carried with it.

In the D view, `window_id` and `generation` appear together from `opened`
onward and remain on a child that opened. They are absent on `waiting`,
`skipped`, `key_disagrees`, `already_paired` and `declined`, and on `expired`
if the child never opened. `verdict` is exactly
`{result: "matched", window_id, generation, transcript_hash}`; its window
members MUST equal the enclosing target's. It is required for `matched`,
`granted` and `result_unknown`, and retained on `not_granted` if equality
was reached. It is absent otherwise. C's local view never includes
`window_id`, `generation` or `verdict`.

**Operation encoding.** Params and replies are closed strict JSON objects:
no duplicate or unknown members, no `null` for omitted members, and no
unknown state words or codes. A receiver rejects an unrecognized state rather
than using it as a decision; a UI may show “couldn't finish.” `batch_id`,
`request_id`, `window_id` and full fingerprints are 32 lowercase hex
characters; keys, transcript hashes and `capability` are 64. `short_fp` is
the first eight characters of the §4 fingerprint. Names are strings.
`generation` is the canonical positive-u64 decimal string above. No target
array contains more than 16 entries or repeats a key, and the two accept
arrays share the same 16-entry limit. These operation objects are not §3.10
control or ceremony frame headers.

### 3.11 The second key exchange

The Noise session's keys rest on X25519 alone. Somebody who records a session now could open the recording once X25519 is broken. So two sides that can do it run a second key exchange, ML-KEM-768 (FIPS 203), inside the established session, and change to keys that come from both. Whoever wants to open a recording has to break both.

The exchange stands inside the two hellos (§6). There is no new frame, no feature string and no negotiation: it counts when the dialing side's hello carries a well-formed answer to the accepting side's offer. In this section **D** is the side that dialed (the Noise initiator) and **A** the side that accepted.

**Where it applies.** Every session with an ordinary hello: ordinary sessions, share sessions (§3.7) and leaf bridges (§3.9) in both dial directions, over a direct connection or a relay pipe. `share_ready`, `bridge_ready` and the raw bytes of a bridge come under the new keys. Pairing sessions (§3.6, §3.8, §3.10) have no ordinary hello and don't run it. A rotation (§3.5) opens a new session, which runs its own; there is never a second one within a session.

**The member.** `link_kem` is an optional member of `hello`:

```jsonc
// in A's hello, the offer
"link_kem": {"ek": "<ML-KEM-768 encapsulation key, 1184 bytes>", "r": "<32 random bytes>"}
// in D's hello, the answer
"link_kem": {"ct": "<ML-KEM-768 ciphertext, 1088 bytes>", "r": "<32 random bytes>"}
```

- Every value is canonical base64url without padding, of exactly the length shown.
- A MUST make the key pair and both sides MUST make their `r` fresh for each connection, from a cryptographically secure random source. A makes them only after it has recognised the peer, and keeps them only in memory.
- Members inside `link_kem` that a side doesn't know are ignored. Its own members MUST be there, of the right type and length. `null`, a missing member, another encoding or length, and a value of the other role (`ek` from D, `ct` from A) make it **malformed**. An `ek` that fails FIPS 203's check of the key is malformed, too.

**The order.**
1. A sends its hello right behind message 2, without waiting for anything of D. If A can do the exchange and it isn't switched off (§13), the hello carries the offer.
2. D sends its hello only when it has read A's completely. If A's hello has an offer and D can do the exchange, D encapsulates and its hello carries the answer. D MUST encrypt its hello only then, because encrypting moves the nonce counter.
3. A MUST read D's hello while it is still writing its own. A D that predates this section sends its hello at once, and with small buffers the two would otherwise block each other.

**Outcomes.** There are three:

| outcome | when | keys |
|---|---|---|
| without the exchange | A's hello had no offer, or D's hello has no `link_kem` | the Noise keys go on |
| with the exchange | A offered, and D's hello can be read and has a well-formed answer | both directions change to the new keys, for everything behind the two hellos |
| broken off | everything else (§12) | nobody changes a key, and the connection ends |

- **Where the change lies,** in each direction: the old key up to the Noise message in which that side's hello ends, the new key from its next Noise message on.
- A hello that carries `link_kem` ends its Noise message. Bytes behind it in the same message are a protocol violation (§12). A hello without it, from a D that predates this section, MAY have frames behind it (§5), also when A had offered.
- D changes both keys as soon as its hello is written. A changes them as soon as it has read a well-formed answer, before it checks anything else in D's hello. So every refusal that follows (version, limits, kind of session, bytes behind the hello, a second session) comes under the new key.
- Neither side may decrypt the Noise message behind the other's hello before it has changed. A reader that buffers ahead has to keep ciphertext, not plaintext.
- After its hello, A sends nothing until it has read D's.
- D MUST NOT go on without the exchange when A has offered it and D can do it. No side dials again without it after a failure.

**The keys.**

```
h    = the Noise handshake hash (32 bytes)
ss   = the ML-KEM-768 shared secret (32 bytes)
PRK  = HKDF-Extract-SHA256(salt = h, IKM = ss || r_A || r_D)
t    = SHA-256(ek || ct)
K_DA = HKDF-Expand-SHA256(PRK, "ck-link-pq-v1 dialer to acceptor" || t, 32)
K_AD = HKDF-Expand-SHA256(PRK, "ck-link-pq-v1 acceptor to dialer" || t, 32)
```

All inputs are raw bytes, and the labels are ASCII without a terminator. `K_DA` replaces the Noise key from D to A, and `K_AD` the one from A to D. The nonce counters go on and are not reset. The cipher stays ChaCha20-Poly1305, and so do the limits of §3.5.

- **Why the two random values are in it.** The new keys have to hold if either exchange does. If X25519 is broken and ML-KEM holds, an attacker reads both hellos but doesn't know `ss`. If ML-KEM is broken and X25519 holds, `r_A` and `r_D` have crossed inside the Noise session, so he doesn't know these 64 bytes. `h` can't do that job, because it's a hash over values that an attacker may know.
- `h` itself doesn't change. The confirmation words, the pairing proofs and the session assertion (§3.6, §3.6.1) stay on it, and the assertion stays the first frame after the hello.

**What it doesn't cover.** The hellos themselves stay under the Noise keys, so a recording could show later which two devices connected, with the hello's contents. Authentication stays on the X25519 static keys: whoever has a device's private key can pass for it in a live session. What was recorded before stays closed to him.

**Secrets.** `ss`, PRK, the private key, both random values and the new keys are wiped from an implementation's own buffers as soon as they aren't needed, also when the exchange breaks off. A raw hello and `link_kem` MUST NOT be logged, not even inside the text of an error (I4). Both sides SHOULD note for each connection whether it ran the exchange.

**Time.** Both sides MUST send small packets at once (`TCP_NODELAY`). Otherwise the end of A's hello can wait for an acknowledgement, and D waits for that end. A SHOULD do nothing before its hello that the hello doesn't need.

The `link-kem-v1` vectors ([`test-vectors/link-kem-v1/`](../test-vectors/link-kem-v1/README.md)) are normative for the bytes: a complete exchange with every value by name, and the shapes of the member that a receiver accepts and refuses.

### 3.12 Introductions between computers

A computer A that is paired with two computers B and C can introduce them to
each other, so that nobody has to compare a code for that pair. A is the
**introducer**. Everything in this section holds for B and C alike.

"Paired" in this section means a pairing that works now: made here and not by an
organization, verified, class `computer`, not removed, not gone from the account,
not ended because one of the two joined the account again, and not held after a
restore.

**What each side trusts.** B takes A's word that this static key belongs to a
computer that is paired on A, for that computer's machine id, and, when A says
so with `added`, that the introduction comes from an addition with a code. A
passes on the values that were bound at its own pairing, never ones that it read
from the account's device list. B checks the rest against its own signed device
list: the key is a live, approved device of the account, its record lists
`fed-serve` with the platform `macos`, `windows` or `linux`, and it isn't B. The
name that B shows comes from that list or B's own data. A sends none. The account
service can't introduce anybody. Whoever controls A and can also bring a device
onto the account can get it paired where A has the permission below.

**The permission.** The remote pairing permission (§3.10) has a third class,
`computer`, beside `phone` and `app`. It's kept per direction, and unpairing or
pairing again clears it. A yes to a question that names this permission can set it;
a permission for phones or apps never includes it. A pairing written from a saved
approval for an addition with a code sets it for the other computer. Without such
an approval, an introduction sets it only if the first open carried `added: true`
and B accepted on A's permission, without asking B's person. A yes just to the
introduction does not give the new computer that permission.

B accepts an introduction without a question only if A has this permission on B
or B has a saved approval ready for this pairing, and B has no mark (below) for
the introduced computer and isn't unsure about that mark. B is unsure about a
computer that it holds back since its store was restored, and about every computer
while an older store is in place and B can't read whom its person has unpaired.
Otherwise B asks its person. No upgrade changes the permission of an existing pairing.

**When A introduces.** After a six-digit pairing (§3.8) with a computer X, A creates
one introduction of X with each other computer that is paired on A. After an
addition with a code, the approving computer creates introductions only for the
pairings it reviewed for that addition, and stores their origin with them. An
introduction never causes another one. Otherwise A introduces only when a person
asks for it; it never does so because it notices that two older computers aren't
paired. A pair has at most one live introduction, and at most one automatic one
per pair of pairing generations. An introduction is stored on A, lives 30 days,
and ends when either computer is unpaired on A or removed from the account.

**Frames.** They travel on the ordinary session between two paired computers, and
only if both hellos list `introduce-v1` (§6). None has a body. All headers are
closed, strict JSON (§5.0). From any other peer, or on any other session, they're
a protocol violation (§12).

```json
{"type":"computer_links","computers":["<32 hex>"]}
{"type":"introduce_open","introduction_id":"<32 hex>","device_key":"<64 hex>","machine_id":"<32 hex>"}
{"type":"introduce_state","introduction_id":"<32 hex>","state":"waiting","reason":"person"}
{"type":"introduce_commit","introduction_id":"<32 hex>"}
{"type":"introduce_cancel","introduction_id":"<32 hex>"}
```

`introduction_id` is 16 fresh random bytes and is never used again. The receiver
keys everything by A's key, A's pairing generation there, and the id. A frame
counts only for the peer and the generation of the session on which it came.

For an introduction from an addition with a code, A appends `"added":true` to
`introduce_open` if both hellos also list `introduce-added-v1`. It omits the member
otherwise. Any value other than the JSON boolean `true`, or the member without
that negotiation, is a protocol violation.

| `state` | `reason` | Meaning |
| --- | --- | --- |
| `waiting` | `account`: the computer isn't in this side's device list yet, or this side has no device list at the moment, for example because it is signed out. Also until a side has its list after a start or a lost connection to the account service, because what it has saved about that computer can be out of date; and for at most two minutes if the computer counts as removed there, because its return can reach the two sides at different times. `person`: this side's person has to answer. `surface`: nobody can be asked now | Not decided. A keeps the introduction open |
| `accepted` | none | This side agrees. It gives nothing yet |
| `paired` | none | The pairing stands here, by this introduction or from before |
| `refused` | `declined`, `no_answer`, `machine_already_paired`, `removed`, `changed`, `ended`, `unknown`, `too_many` | Final for this id |

`reason` is there exactly for `waiting` and `refused`.

| `refused` with | Meaning |
| --- | --- |
| `declined` | The person said no |
| `no_answer` | The question ran out |
| `machine_already_paired` | Another pairing, or this side itself, has this machine id |
| `removed` | This side has a device list of the account, and the computer isn't in it any more, or it is known there as something other than a computer |
| `changed` | The computer isn't the one that was introduced any more: its enrollment changed, the id came with another key or machine id, or its first hello named another machine id |
| `ended` | The introducer took it back, isn't paired there any more, or lost the permission on which the acceptance rested |
| `unknown` | Nothing is stored for this id |
| `too_many` | This introducer has too many introductions there: 50 undecided or 500 in 30 days |

1. **Open.** A sends `introduce_open` to each side when it's connected. The side
   stores the introduction and reports its state.
   An introduction that still waits for the device list isn't ended by a removal
   or a return of that computer that the list brings: the side decides with the
   new list.
2. **Repeat.** A sends the same open again after each reconnect, and every 10
   minutes while the side is `waiting`. This asks for the state: the side reports
   the present one, asks nobody again, and extends no deadline. A side also
   reports by itself when its state changes. Whether the open carried `added` is
   saved at the first open; a change in that member on a repeat is not an error
   and does not change the stored value.
3. **Commit.** When each side is `accepted` or `paired`, at least one is
   `accepted`, and both have reported it on their present sessions, A stores that
   it commits. It then sends `introduce_commit` to every side that isn't `paired`,
   without waiting for the other one's answer. While a side is away, A sends no
   commit, because a commit to one alone would leave half a pairing. A repeats the
   commit after each reconnect until that side reports `paired` or `refused`.
4. **Grant.** Only the commit leads to the grant. A handshake of the introduced key
   never does: a message 1 can be replayed (§3.8), and before the grant that key
   gets zero bytes.
5. **End.** If one side refuses, A cancels the other. If both report `paired`, the
   introduction is done. If one is `paired` and the other `refused`, A stops.

An ended introduction stays ended. A late open, commit or cancel is answered with
its final state while the row is kept (30 days from the open), and with `unknown`
afterwards. There's one change after `paired`: a side that ended the pairing
because of the machine id reports `refused` with `changed`. A takes that in, and
neither opens nor commits again by itself.

**The grant** is one transaction under the lock of the roster retirement journal,
as for the other ways to pair. It checks again that:

- the introduction is stored as `accepted`, for this A at this generation, and is
  at most 30 days old;
- A is paired there now, and either still has the permission, this side has a
  saved approval ready for the pairing, or this side's person said yes to this
  very introduction;
- the introduced computer is still in the signed device list as above, with the
  enrollment id and roster version stored when it was first found there. A
  supersession generation that has risen since doesn't matter (§3.8). So neither a person's yes nor an acceptance outlives a removal, a rejoin,
  an unpairing or a new pairing of that computer;
- the key isn't removed, and no other pairing has the machine id. This side's own
  machine id counts as taken, too. A row that is removed, or gone from the account,
  doesn't count and is replaced. A row that is held after a restore does count:
  only a person decides about it.

It then writes what a pairing by code writes: the roster row with the class
`computer`, the display name, the automatic shares and the audit row. It also
records who introduced the computer. For a computer that is paired there already
it changes nothing and reports `paired`. A share that this side's person had
switched off for that computer stays off.

**An introduction can cross a pairing by code** of the same two computers (§3.8).
Whichever comes first on a side, that side ends up with the pairing by code: a
later commit changes nothing, and a later grant by code replaces the introduced
pairing. The machine id then comes from the ceremony, and the session of the
replaced pairing rotates.

**The machine id is proven at the first session.** The first authenticated
ordinary hello of the introduced computer MUST carry the machine id that A named.

- **Another id:** the receiver ends the pairing before it sends a catalog or
  serves a share, says so in its log and audit, and reports `refused` with
  `changed` to A.
- **No id:** the receiver refuses this session with
  `bye {code:"fed_machine_unproven"}` directly after the hello. The pairing
  stays, still unproven, and the next hello is checked again. The receiver sends
  the same if it can't check the id just then.

Until the id has come, the receiver serves that computer no session of any kind.
A computer that gets `fed_machine_unproven` waits before it dials again as after a
failed dial (§2.1), although its session was open for a moment. The pause grows
from one such end to the next.

**The mark.** Unpairing a computer by hand, or a no to the question, leaves a mark
for its key on that side. A marked computer is never accepted without a question,
whoever introduces it. Pairing it by code, or a yes to the question, clears the
mark. If the marks can't be read, every introduction asks. Unpairing also ends
every stored introduction of that computer, in the transaction that deletes the
roster row. Marks are part of a trust export. Stored introductions aren't, and an
import drops those that are there.

**Asking.** The question names both computers and the introducer, all from this
side's own data. There's one question per introduction, and at most five per
introducer and hour; further ones stay `waiting` with `person`. A no is
`declined`, and no answer is `no_answer`. After either, only a person's new request
on A leads to another question. A question that a restart cut off counts as not
asked.

**`computer_links`** goes both ways after the hello and after each change. It lists
the fingerprints (§4) of the computers with which the sender is paired, sorted,
without repeats, at most 50. It's for the person's page only: it never grants,
starts or ends anything.

A choice of different message hubs doesn't hold up an introduction. The samples are
in [`test-vectors/introduce-v1.2`](../test-vectors/introduce-v1.2/README.md), and
push-wire.md describes the local operations.

## 4. Peer identity and fingerprints

- Peer identity = the 32-byte X25519 static public key. Display names are cosmetic.
- **Fingerprint** (drives the `fed:` namespace): lowercase hex of the **first 16 bytes (128 bits) of SHA-256(static public key bytes)** — 32 hex chars. 128 bits keeps second-preimage work out of reach; module-id length stays sane.
- Namespace: a peer's modules re-export locally as `fed:<fingerprint>:<remote module_id>` under the subc daemon's reserved `fed:` module-id prefix. The colon in module ids is reserved to this scheme; remote module ids containing `:` are rejected at catalog translation (§7.3).

Test vector:

```
static pubkey (hex): 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
sha256:              ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9
fingerprint:         ae216c2ef5247a3782c135efa279a3e4
module id example:   fed:ae216c2ef5247a3782c135efa279a3e4:aft
```

## 5. Inner framing: fed-frames

The decrypted payloads of a session's transport messages concatenate, in order, into one **logical byte stream** per direction (Noise messages are an ordered, lossless pipe over TCP). Fed-frames are parsed from that stream; a fed-frame may span any number of Noise messages and Noise message boundaries carry no meaning. The one exception is a `hello` with `link_kem`: it ends its Noise message, because the keys change there (§3.11).

```
fed-frame:
  u32 header_len   (LE; MUST be ≤ 65536)
  header           header_len bytes, UTF-8 JSON object
  u32 body_len     (LE; MUST be ≤ negotiated max_body_bytes, §6)
  body             body_len bytes, opaque
```

- The header is a JSON object with a required string field `"type"` (§5.0's depth cap is the nesting bound; `effect` is a nested object). Unknown **fields** in a known type are ignored (additive evolution), except in the six closed subscription headers and the three closed share headers (§5.1). Unknown **types** are ignored entirely (§11 makes "unknown type that needed an answer" unreachable), except on a share session, where any type outside §3.7's list is a violation, and on a computer pairing session, where any type outside §3.8's six ends the attempt.
- JSON over a binary sub-layer is deliberate: headers stay readable for people and simple tools; bodies stay raw bytes (no base64 tax on tool payloads).
- `header_len > 65536` or `body_len > negotiated cap` from an authenticated peer is a **protocol violation** (§12): both caps are known to the sender, so an oversize declaration is never legitimate. The receiver MUST NOT buffer past either cap.
- **Type-dependent body cap:** after parsing a `catalog` header and before allocating or buffering its body, the effective cap is `min(negotiated max_body_bytes, 1_048_576)` (§7.2 Class A) — a `catalog` frame declaring more is the same §12 violation, and the catalog-specific cap also bounds its incomplete-frame allocation. The smaller negotiated cap always wins; both values are known to the sender, so an over-cap catalog declaration is never legitimate.
- **Share caps:** the same rule applies to the two share types that carry a body, with their own constants (§10): after parsing a `share_call` header the effective cap is `min(max_body_bytes, SHARE_FRAMED_BODY_MAX)` for a negotiated v2 framed call and `min(max_body_bytes, SHARE_CALL_BODY_MAX)` otherwise, and after parsing a `share_result` header it is `min(negotiated max_body_bytes, SHARE_RESULT_BODY_MAX)`. A larger declaration is a §12 violation, refused before any body byte is buffered.
- Body content depends on type: JSON for `catalog`, opaque relay bytes for `call`/`call_frame` (a framed `call` body has the §8.1 layout, which only §8.3 parses), `effect_status_list_result`, `subscribe` and `notice`, a JSON error body on `end` only when its `reason` is `module_error` (§5.1 note ²), the management call or §8.1 framed management body for `share_call`, the recorded answer or a JSON error body for `share_result` (§5.1 note ³), empty otherwise (including `effect_status_list`, `open`, `subscription_refused`, `unsubscribe`, `share_ready` and the three bridge types; a nonzero `body_len` on a bodyless type is a protocol violation).

### 5.0 Strict JSON (normative for all fed-parsed JSON)

Everywhere the fed layer parses JSON (fed-frame headers, `catalog` bodies, the §8.3 call-body parse), the parser MUST enforce: UTF-8; top level is an object; **duplicate member names at any object level are rejected**; numbers are finite; nesting depth ≤ 128. A document failing any of these is a protocol violation for headers/catalogs, `fed_bad_call` for call bodies. This kills the JSON-parser-divergence class (duplicate-key smuggling, NaN, deep-nesting stack abuse) at the door rather than per-feature. It applies only to what the fed layer itself parses; relayed opaque bytes such as call results and module errors are untouched.

Protocol-defined integer fields in fed headers/bodies MUST be non-negative integers < 2^53 (safe-integer range compatible with JavaScript number parsing). Out-of-range or wrong-typed values in a known field are a protocol violation, not a value to clamp; `generation` and, for a receiver that understands it, `payload.max_bytes` retain their specified bounds. This rule does not apply to module-authored verbatim catalog content: `modules[].tools[].schema` and `modules[].management.config_schema` are opaque JSON. A receiver accepts any valid JSON number there without validating its sign, integer range, or schema semantics. Members a reader does not know are ignored without field validation, including numeric validation. The document-level strict-JSON rules above still apply.

**Header schemas are binding:** for each type in §5.1, the fields named in this spec are required with exactly the stated types (`effect.incarnation` = UUID-format string, `effect.seq` = safe integer, `k` ∈ the enumerated set, `deadline_ms` = safe integer, etc.). A known-type header missing a required field or failing a type/range check is a protocol violation (§12) — never a guess, never a default.

### 5.1 Type registry (v1)

| type | direction | body | purpose |
|---|---|---|---|
| `hello` | both, first message; the accepting side's goes first (§6) | none | version/feature/limit negotiation (§6) |
| `bye` | both | none | graceful close / typed close reason; may carry `restarting` (§9). The dialing side may send one instead of its `hello` (§6) |
| `keepalive` | both | none | liveness (§9); may carry `confirmed_watermark` and `confirmed_effects` (§8.8), and `echo` and `echoed` (§9; require `echo-v1`) |
| `catalog` | both | JSON | exposed-catalog snapshot (§7) |
| `call` | origin → serving | opaque | tool-call forward (§8); may carry `confirmed_watermark` and `confirmed_effects` (§8.8), and `framed` (§8.1; requires `framed-calls-v1`) |
| `call_frame` | serving → origin | opaque | response/error/progress relay (§8) |
| `call_cancel` | origin → serving | none | best-effort cancel (§8.6) |
| `effect_status` | origin → serving | none | ledger query for one effect (§8.8; requires `effects-v1`) |
| `effect_status_result` | serving → origin | opaque¹ | recorded outcome / not-found, perhaps still running / expired / confirmed (§8.8; requires `effects-v1`; `confirmed` requires `effects-v2`) |
| `effect_status_list` | origin → serving | none | ledger query for 1–32 effects (§8.8; requires `effects-v2`) |
| `effect_status_list_result` | serving → origin | opaque¹ | ordered ledger answers (§8.8; requires `effects-v2`) |
| `pairing_result` | computer → phone on QR pairing sessions; both ways on computer pairing sessions | none | the grant that ends a QR pairing (§3.6), or that one side's computer pairing grant has committed (§3.8); a protocol violation on any other session |
| `pair_commit` | Noise initiator → responder, computer or remote ceremony only | none | the initiator's commitment `c` (§3.8, §3.10) |
| `pair_nonce` | Noise responder → initiator, computer or remote ceremony only | none | the responder's nonce `N_R`; machine id only in §3.8 |
| `pair_reveal` | Noise initiator → responder, computer or remote ceremony only | none | the initiator's nonce `N_I`, checked against `c`; machine id only in §3.8 |
| `pair_confirm` | both, computer pairing sessions only | none | the sender's operator's answer, `match` true or false (§3.8) |
| `pairing_attestation` | phone → computer, QR pairing or phone remote ceremony only | none | optional proof of the genuine app, App Attest or Android: after message 2 (§3.6) or after reveal (§3.10) |
| `session_assertion` | phone → computer, first frame after `hello` | none | optional App Attest assertion or Android signature that marks this session's routes `build_class: production` (§3.6.1) |
| `subscribe` | origin → serving | opaque | open a subscription to a watch operation (§8.9; requires `subscribe-v1`) |
| `open` | serving → origin | none | the subscription was admitted and delivered to the module; notices may follow, and a module refusal arrives as `end {module_error}` (§8.9; requires `subscribe-v1`) |
| `subscription_refused` | serving → origin | none | the subscription did not open; carries one `code` (§8.9; requires `subscribe-v1`) |
| `notice` | serving → origin | opaque | one module notice, verbatim (§8.9; requires `subscribe-v1`) |
| `end` | serving → origin | none or JSON² | the subscription's single terminal; carries one `reason` (§8.9; requires `subscribe-v1`) |
| `unsubscribe` | origin → serving | none | cancel a subscription (§8.9; requires `subscribe-v1`) |
| `share_ready` | computer → phone, share sessions only | none | the share slot is taken and calls may follow (§3.7; requires `share-v1`) |
| `share_call` | phone → computer, share sessions only | JSON within `SHARE_CALL_BODY_MAX`, or §8.1 framed bytes within `SHARE_FRAMED_BODY_MAX` on v2 | one share management call (§3.7, §8.10; framing requires `share-v2`) |
| `share_result` | computer → phone, share sessions only | none or JSON³, at most `SHARE_RESULT_BODY_MAX` | the single answer to one `share_call` (§3.7, §8.10; requires `share-v1`) |
| `bridge_ready` | hub computer → bridging computer, leaf bridges only, once | none | the leaf port is connected; the last frame of its Noise record, after which every record carries raw leaf bytes (§3.9; requires `leaf-bridge-v1`) |
| `bridge_request` | bridging computer → hub computer, ordinary computer sessions only | none | asks the hub to dial a leaf bridge carrying `bridge_id` (§3.9; requires `leaf-bridge-v1`) |
| `bridge_refused` | hub computer → bridging computer, ordinary computer sessions only | none | the hub refused a `bridge_request` before dialing; carries `bridge_id` and `code` (§3.9; requires `leaf-bridge-v1`) |
| `remote_pair_open` | C → T, ordinary computer session | none | ask to open a window for D and its class (§3.10; requires `remote-pair-v1`) |
| `remote_pair_opened` | T → C, ordinary computer session | none | the allocated window id and generation (§3.10; requires `remote-pair-v1`) |
| `remote_pair_code` | T → C, ordinary computer session | none | the code and transcript hash for the open window (§3.10; requires `remote-pair-v1`) |
| `remote_pair_confirm` | C → T, ordinary computer session | none | C's decision on that transcript (§3.10; requires `remote-pair-v1`) |
| `remote_pair_cancel` | C → T, ordinary computer session | none | cancel the named live window (§3.10; requires `remote-pair-v1`) |
| `remote_pair_done` | T → C, ordinary computer session | none | terminal outcome after opened (§3.10; requires `remote-pair-v1`) |
| `remote_pair_refused` | T → C, ordinary computer session | none | typed open or window failure (§3.10; requires `remote-pair-v1`) |
| `approval_key_vouch` | A → B, ordinary computer session | none | A vouches for a desktop app approval key (§3.10; requires `approval-key-v1`) |
| `approval_key_result` | B → A, ordinary computer session | none | recorded key or refusal (§3.10; requires `approval-key-v1`) |
| `own_app_key` | either direction, ordinary computer session | none | the sender's current Alfonso approval key for records only (§3.10; requires `own-app-key-v1`) |
| `own_app_key_result` | either direction, ordinary computer session | none | kept, none or refused (§3.10; requires `own-app-key-v1`) |
| `computer_links` | both, ordinary computer session | none | the computers with which the sender is paired (§3.12; requires `introduce-v1`) |
| `introduce_open` | introducer → introduced, ordinary computer session | none | introduce a computer, or ask for the present state (§3.12; requires `introduce-v1`) |
| `introduce_state` | introduced → introducer, ordinary computer session | none | this side's state of one introduction (§3.12; requires `introduce-v1`) |
| `introduce_commit` | introducer → introduced, ordinary computer session | none | both sides agree: write the pairing (§3.12; requires `introduce-v1`) |
| `introduce_cancel` | introducer → introduced, ordinary computer session | none | the introduction is taken back (§3.12; requires `introduce-v1`) |
| `remote_pair_window` | T → D, remote ceremony only | none | the authenticated window binding before the commitment (§3.10) |
| `remote_pair_match` | D → T, remote ceremony only | none | D's codes-match answer (§3.10) |
| `remote_pair_status` | D → T, remote status only | none | request the saved result for one attempt (§3.10) |
| `remote_pair_result` | T → D, remote ceremony or status only | none | granted with T's key, or not granted (§3.10) |

¹ `effect_status_result` carries a body only when `status:"recorded"` and `body_omitted` is false (the recorded terminal's body, verbatim); otherwise `body_len` MUST be 0. `effect_status_list_result` carries the concatenation of included recorded bodies in item order. Its frame `body_len` MUST equal Σ included item `body_len` exactly (0 when nothing is included); any mismatch is a §12 protocol violation.

² `end` carries a body only when `reason` is `module_error`, and then the body MUST be a §5.0 strict-JSON object with a non-empty string `code`, an optional string `message` and an optional `detail` of any JSON type (the module's error body, rewrapped per §8.9). A non-empty body on an `end` whose `reason` is one of the other eight known reasons (`completed`, `unsubscribed`, `lagged`, `module_restarted`, `not_exposed`, `revoked`, `rotating`, `draining`) is a §12 protocol violation. An `end` with a reason the receiver doesn't know keeps whatever body it carries, unparsed, so a later reason can define one.

³ `share_result` carries no body when `k` is `in_progress`. With `k:"response"` the body is the module's recorded response, verbatim. With `k:"error"` it MUST be a §5.0 strict-JSON object with a non-empty string `code` and, if present, a string `message` (the §8.5 error body); anything else is a §12 protocol violation.

**Share headers are closed.** The three share types have exact header member sets, like the subscription headers below and for the same reason: `share_ready` is exactly `type`; `share_call` is `type`, `share_id`, `module`, plus optional `framed: true` only on a v2 session; `share_result` is `type`, `share_id`, `k`, plus `never_ran` only as `true` on a `k:"error"`. The member rules are in §3.7. All three are protocol violations on any session that is not a share session, whatever was negotiated, as `pairing_result` is outside a pairing session.

**Bridge headers are closed.** `bridge_ready` is exactly `type`; `bridge_request` is `type` and `bridge_id`; `bridge_refused` is `type`, `bridge_id` and `code`, where `code` is `fed_bridge_unavailable` or `fed_busy`. `bridge_ready` is a protocol violation on any session that is not a leaf bridge; `bridge_request` and `bridge_refused` are violations anywhere but an ordinary session that negotiated `leaf-bridge-v1`. The member rules are in §3.9.

**Remote pairing headers are closed.** Every §3.10 header is bound to its specified scope, direction and members, including `bye` and the pairing headers that have a separate §3.8 form. On a remote ceremony or status session any other vocabulary is a violation.

**Subscription headers are closed.** The six subscription types have exact header member sets, and a header with a member missing or any extra member is a header-schema violation (§12). This is a deliberate exception to §5's unknown-field rule: subscription vocabulary grows by a new feature, never by an additive field.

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
- `code` and `reason` are non-empty strings from open sets. A receiver keeps an unknown value as a string; it is never a violation. The known values are listed in §8.9.
- The subscription vectors (`test-vectors/fed-subscriptions-v1/`) are normative for the bytes of all six types.

Reserved type names (MUST NOT be reused for anything else): `ledger.*`, `relay.*`, `leaf.*`.

## 6. hello: negotiation

The **first fed-frame in each direction MUST be `hello`**, with one exception below; any other type first is a protocol violation.

**The order: the accepting side first.** The Noise responder sends its hello immediately on handshake completion, without waiting for anything. The Noise initiator sends its own only when it has read that one completely, and then at once. The responder MUST read while it still writes, because an initiator that predates this order sends its hello at once, too.

**A `bye` instead of the initiator's hello.** An initiator that can't use the responder's hello sends a `bye` as its first and only frame:
- `fed_protocol_violation` if it can't read the hello;
- `fed_limits_unsupported` if the offer in `link_kem` is malformed (§3.11);
- `fed_internal` if it can't make its own part of the second key exchange.

The responder reads it, logs the reason and closes. If the initiator doesn't like something else in a hello that it could read (version, limits, session kind), it sends its hello first and its `bye` behind it. A phone that dials a share session closes without any frame if the computer doesn't list `share-v1` (§3.7).

**Nothing that a person keeps secret ever goes into a hello.** It stays readable to somebody who recorded the session and breaks X25519 later (§3.11).

```jsonc
{
  "type": "hello",
  "versions": [1],                 // inner protocol versions supported
  "features": [],                  // capability strings; v1 baseline = []
  "max_body_bytes": 16777216,      // largest fed-frame body this side will accept
  "max_in_flight": 64,             // peer-wide serving execution permits (§8.7, incl. ledgered post-advisory dispatch)
  "max_subscriptions": 16,         // only with subscribe-v1: live subscriptions this side serves for the peer (§8.9)
  "keepalive_interval_ms": 15000,  // this side's own send cadence when idle
  "incarnation": "6f0a…-uuid",     // origin incarnation (§8.2)
  "ledger_epoch": "9b1d…-uuid",     // REQUIRED: this side's serving-ledger epoch (§8.8)
  "device_name": "work-laptop",    // display only, never trusted for anything
  "connection_attempt_id": "0123456789abcdef0123456789abcdef", // optional
  "machine_id": "fedcba9876543210fedcba9876543210",            // optional
  "key_record": {"keys": {"msgsig_ed25519": {"pub": "…", "version": "3"}}}, // optional
  "key_record_seen": {"msgsig_ed25519": "2"},                            // optional
  "session_kind": "share",         // optional, initiator only; never with connection_attempt_id (§3.7); or "leaf_bridge" (§3.9)
  "bridge_id": "4f1c2b7a9e3d5f60718293a4b5c6d7e8", // optional, leaf_bridge hellos only (§3.9)
  "link_kem": {"ek": "…", "r": "…"}, // optional: the offer; the initiator's answer has "ct" for "ek" (§3.11)
  "app_version": {"version": "1.1", "build": "553"} // optional: a phone or an app names its own version, display only
}
```

- **Version:** effective inner version = highest common entry of both `versions`. No common version → `bye {code:"fed_version_unsupported"}` + close (post-auth, so a typed error is safe — no oracle concern). Each side has the other's `versions` by then, so it can tell a person who needs the update: the side whose highest entry is the lower one.
- **Features:** capability-gated evolution, like subc's `control_ops`. A sender MUST NOT emit a non-v1-baseline type or field unless the peer advertised the governing feature. Unknown feature strings are ignored. The following features are defined:
  - **`on-behalf-v1`**: `call` headers may carry `on_behalf_of` (§8.11). Negotiated only when both hellos list it and `mgmt-v1`. A daemon-backed receiver lists it only when its daemon advertises `scope-federated/v1`.
  - **`call-origin-v1`**: `call` headers may carry `origin`, and run and flow claims may carry additional identity members (§8.12). Negotiated only when both hellos list `call-origin-v1`, `on-behalf-v1` and `mgmt-v1`. Callosum offers it only to paired computers, and only when it offers `on-behalf-v1` and its daemon advertises `scope-federated/v2`.
  - **`mgmt-v1`**: the peer understands ManagementSurface catalog entries (§7.1) and `surface:"management"` calls (§8.1). A sender never includes `management` entries in snapshots toward, or emits management calls toward, a peer without it.
  - **`effects-v1`**: the peer implements the §8.8 effect ledger: the `mutating` call marker, `effect_status`/`effect_status_result`, and the `confirmed_watermark` field. A mutating call toward a peer without `effects-v1` is refused at the origin with `fed_effects_unsupported`; it is never sent unprotected. Pure calls to peers without the feature work unchanged.
  - **`effects-v2`**: the peer understands §8.8 list queries and confirmed ranges. `effect_status_list`, `effect_status_list_result`, `confirmed_effects`, the `confirmed` status and `body_deferred` are legal only when both hellos listed `effects-v1` and `effects-v2`; receiving one from a peer whose hello lacked either is a §12 protocol violation. Readers ship first: an origin sends these types and fields only when the other side advertises `effects-v2` (and both hellos listed `effects-v1`).
  - **`subscribe-v1`**: the peer implements §8.9 subscriptions. It is negotiated only when both hellos list `subscribe-v1` and `mgmt-v1` (subscriptions are to management operations), the same both-sides rule as `effects-v2` above. On a session where it is not negotiated, none of the six subscription types (§5.1) is legal, receiving any of them is a §12 protocol violation, and the serving side shows that peer no watch operation in its catalog (§7.1).
  - **`presence-review-v1`**: a one-sided announcement that the serving computer accepts `reviews: true` on `callosum.presence_watch`. A device may send `reviews: true` only if the computer lists this feature in its authenticated hello on the current ordinary session. If the feature is absent, a device opting in to any-device notices sends `{"any_device": true}` alone. Check again on every session; never infer support from the operation name, the daemon manifest, or an earlier session. The device does not need to list the feature, and the announcement does not change the watch's admission rules.
  - **`presence-marks-v1`**: a one-sided announcement that the serving computer accepts `marks: true` on `callosum.presence_watch`: a mark after the replay of open requests, and the time left in every request notice (push-wire.md). Computers list it in the same hellos as `presence-review-v1`. A device may send `marks: true` only if the computer lists this feature in its authenticated hello on the current ordinary session; a computer that doesn't list it takes the member as unknown and opens a plain watch without any opt-in. Check again on every session. The device does not need to list the feature, and the announcement does not change the watch's admission rules.
  - **`presence-words-v1`**: a one-sided announcement that the serving computer accepts `words: true` on `callosum.presence_watch` for optional display phrases alongside `summary` (push-wire.md). A device may send `words: true` only if the computer lists it in its authenticated hello on the current ordinary session; otherwise the member is unknown and the computer opens a plain watch. The watching device does not advertise this feature in return.
  - **`presence-result-v1`**: a one-sided announcement that the serving computer accepts `results: true` on `callosum.presence_watch`: one more notice that says whether the service counted the device's signed answer (push-wire.md). A device may send `results: true` only if the computer lists this feature in its authenticated hello on the current ordinary session; otherwise the member is unknown and the computer opens a plain watch. Check again on every session. The watching device does not advertise this feature in return, and the announcement does not change the watch's admission rules.
  - **`share-v2`**: share framing and the v2 session budgets (§3.7, §8.10). A computer lists it together with `share-v1` only after the boot sweep and local-catalog gates pass. A phone lists it to request v2. Both hellos on that share session must list it. It does not require `framed-calls-v1` on the share session.
  - **`share-v1`**: this side serves share sessions (§3.7, §8.10). Only a serving side (a computer) lists it, and it lists it in **every** hello it sends while it can serve them, on ordinary sessions too, because a phone learns it from whatever session it has. It is not negotiated per session: it is an advertisement the phone records. A share session is opened only toward a side whose hello listed it; the three share types are legal only on a share session (§3.7) and are §12 violations on any other.
  - **`leaf-bridge-v1`**: this side opens and serves leaf bridges (§3.9). A computer lists it only in hellos to peers whose roster class is `computer`. It is negotiated when both hellos list it; `bridge_request` and `bridge_refused` are legal only on an ordinary session where it is negotiated, and a computer opens a bridge only to a peer whose current ordinary session negotiated it.
  - **`remote-pair-v1`**: this computer understands the §3.10 C↔T control frames. List it only in ordinary hellos to peers whose roster class is `computer`. Both hellos must list it before either side sends any remote-pairing control frame. It does not itself give permission to confirm.
  - **`approval-key-v1`**: this computer understands desktop approval-key vouches and results (§3.10). List it only in ordinary hellos to current verified roster computers. Both hellos must list it; negotiation alone does not grant permission to vouch.
  - **`approval-key-rsa-v1`**: this computer accepts the RSA-2048 SPKI key form in desktop approval-key vouches (§3.10). List it alongside `approval-key-v1`; both hellos must offer both features to send RSA vouches.
  - **`own-app-key-v1`**: this computer can name and receive the approval key of a paired computer's own Alfonso for shared records (§3.10). List it only to verified computers; both hellos must offer it. It does not confer permission to add apps or grant a key for answers.
  - **`introduce-v1`**: this computer understands the frames with which a computer introduces two of its paired computers to each other (§3.12). List it only in ordinary hellos to current verified roster computers. Both hellos must list it. Negotiation alone gives no permission to introduce.
  - **`introduce-added-v1`**: this computer understands `"added":true` on `introduce_open` (§3.12). Only offer it alongside `introduce-v1`; both hellos must list both features before a sender uses the member.
  - **`framed-calls-v1`**: the peer understands framed management calls: a `call` with `framed: true` whose body is the §8.1 length-prefixed JSON head followed by raw payload bytes (§8.3), and the catalog's operation `payload` declarations (§7.1). It is negotiated only when both hellos list `framed-calls-v1` and `mgmt-v1` (only management operations accept payloads), the same both-sides rule as `subscribe-v1`. An origin (a phone) sends a framed call only on a session where it is negotiated; receiving one on any other session is a §12 protocol violation, closed before anything is admitted or dispatched. On a session without it the serving side shows no `payload` declarations, so the catalog bytes are exactly those of a module that declares none. Callosum lists it in every hello as a serving side; it never originates framed calls.
  - **`echo-v1`**: this side answers echo requests on keepalives (§9). Negotiated only when both hellos list it, and only on ordinary sessions. A share session, a leaf bridge and a pairing session never use it, whatever their hellos list. Without it, both sides ignore the `echo` and `echoed` members like any unknown member.

  **Retired: `deferred-v1`.** Peers running older versions may still offer this feature, but
  callosum neither offers nor negotiates it. Old `deferrable` catalog marks are
  ignored. A call with any `deferred` member still gets the ledger's existing
  answer for a known effect; a fresh effect gets `fed_bad_call` before admission.
  A marked call never runs as an ordinary call. The former `fed_not_deferrable`
  and `fed_deferred_quota_full` codes were specific to the retired feature and
  are no longer emitted. Ordinary calls to away providers still get
  `fed_peer_away` (§7.3); no call is queued for later execution.

- **Limits:** effective `max_body_bytes` for each direction = the **receiver's advertised value** (the sender enforces the peer's cap on send and the receiver enforces its own on receive, so the two views agree by construction). Same rule for `max_in_flight`. Defaults: 16 MiB, 64. Both are profile settings per peer (§13); a sender with a payload over the peer's cap fails the call locally with `fed_body_too_large`; it MUST NOT transmit it.
- **Valid ranges (hello is rejected outside them):** `max_body_bytes` ∈ [4096, 2^32−1]; `max_in_flight` ∈ [1, 4096]; `max_subscriptions`, when present, an integer ∈ [1, 64]; `keepalive_interval_ms` ∈ [1000, 60000]; `versions` non-empty, ≤ 16 entries; `features` ≤ 64 entries; `incarnation` a UUID-format string; `ledger_epoch` a non-empty string; `device_name` ≤ 256 bytes. A hello outside these bounds gets `bye {code:"fed_limits_unsupported"}` + close — a peer advertising a 10^15 ms keepalive is asking to be unreapable, and the answer is no.
- **`session_kind`:** optional. Absent means an ordinary session. The defined values are the string `"share"`, which opens a §3.7 share session, and the string `"leaf_bridge"`, which opens a §3.9 leaf bridge and follows the same rules as `"share"` below. Any other value (another string, a different case, `"ordinary"`, an empty string, a non-string or `null`) gets `bye {code:"fed_limits_unsupported"}` + close, and the session is never arbitrated. A hello with `session_kind: "share"` MUST NOT carry `connection_attempt_id`; one that does gets `bye {code:"fed_limits_unsupported"}` + close. Only the Noise initiator may send `session_kind: "share"`; from the responder it is a protocol violation (`fed_protocol_violation`). The kind is read from the hello, before any of its other fields are stored or acted on.
- **`bridge_id`:** optional, legal only on a hello with `session_kind: "leaf_bridge"`: the hub computer's bridge hello carries the `bridge_id` of the `bridge_request` it answers (§3.9). Exactly 32 lowercase hex characters. On any other hello, or with any other value, it gets `bye {code:"fed_limits_unsupported"}` + close.
- **`link_kem`:** optional. The responder's offer or the initiator's answer of the second key exchange (§3.11), on a hello of every kind. A malformed offer gets `bye {code:"fed_limits_unsupported"}`. A malformed answer is the exception from that code: the responder closes without a `bye`, because it can't know which key the initiator reads with. The same goes for an answer to an offer that wasn't made. A side that has the exchange switched off (§13) ignores an offer, as a version that predates it does.
- **`app_version`:** optional. The version of the app that says hello, such as `{"version": "1.1", "build": "553"}`. A person can then see which version a phone runs.
  - **Form.** An object with exactly the two members `version` and `build`. Each is a string of 1 to 32 characters from `A-Z a-z 0-9 . _ + -`.
  - **Who sends it.** A phone or an app, in the hello of an ordinary session. Computers don't send it. A hello with `session_kind` MUST NOT carry it.
  - **It proves nothing.** It is only what the app says about itself. A receiver MUST NOT decide anything by it: not trust, not admission, not which features work. For that there is `features`.
  - **A malformed value is ignored.** If the value has another type, lacks a member, has a member too many, or holds a string with another length or another character, the receiver goes on as if the member weren't there. The session stays open. This differs from the other members with a fixed form, such as `machine_id`, where a malformed value ends the session. A mistake in a text that is only shown must not cost a phone its connection. Only a hello that breaks the JSON rules of §5.0, for example with a member that appears twice, is refused as ever.
  - **Ignored elsewhere.** A receiver also ignores the member in a hello from a computer, in a share session (§3.7) and in a leaf bridge (§3.9).
  - **Absent means "not said".** Callosum then keeps showing the last version that it was told in this pairing (push-wire.md, `callosum.devices_read`).
- **`connection_attempt_id`:** optional 16 raw bytes encoded as 32 lowercase hex chars, minted once per dial attempt. When both competing live sessions carry it, duplicate-session arbitration prefers the lexicographically lower attempt id after the §3.5 rekey rule and before the legacy lower-initiator tie-break.
- **`max_subscriptions`:** the most live subscriptions this side will serve for the peer, across all of the peer's concurrent sessions (§8.9). It comes from the per-peer profile setting (§13, default 16). A side that lists `subscribe-v1` and serves subscriptions MUST send it; callosum sends it in every hello that lists `subscribe-v1`. An origin-only side (a phone) omits it, and 16 is not an implicit value for a peer that omits it. An origin that negotiated `subscribe-v1` and receives a serving hello without `max_subscriptions` answers `bye {code:"fed_limits_unsupported"}` + close. A present value that is not a JSON integer in [1, 64] (zero, 65, a float, a string, a boolean, `null`) gets `bye {code:"fed_limits_unsupported"}` + close, even on a hello that doesn't list `subscribe-v1`: like every known field, it is range-checked whether or not its feature is negotiated. It is the announcing side's own serving cap: a serving side never takes a limit from the origin's value. Callosum validates the peer's value at hello and uses it to cap locally originated subscriptions. An accepted peer that omits it has no serving capacity for local re-exports (§8.9).
- **Unknown hello fields are ignored.** A receiver MUST ignore a hello field it does not know, including a nested object, and MUST still process the fields it does know. The responder's hello leaves before it knows the initiator's `features`, so no field of it can wait for them. The feature rule above therefore governs every frame after the hello exchange, and the hello's field set is the one place an optional field is added without a feature. `connection_attempt_id`, `machine_id`, `key_record`, `key_record_seen`, `hub`, `session_kind`, `bridge_id`, `link_kem` and `app_version` were all added this way. A field added this way MUST be optional, and its absence MUST mean exactly what a peer that predates it means. An ignored field is never echoed, stored or forwarded. Ignoring unknown fields does not relax the bounds on known ones: a known field out of its bounds is still refused with `fed_limits_unsupported`. The one exception is `app_version`, which is ignored when it is malformed.
- **`machine_id`:** optional. The sender's machine id, exactly 32 lowercase hex characters, as the daemon supervising it minted it; any other value is a protocol violation (`fed_limits_unsupported`). It is a name, never an authority: no admission, trust or skipped check may depend on it. A computer compares it with the id bound to the peer's roster row at pairing and never binds it from a session. A phone or an app may bind it from one, as follows. A peer that mints no id (a phone) omits it.
  - **Which paired computer an id means on a phone or an app.** Pairing by QR code (§3.6) carries no machine id. A phone or an app therefore keeps the id of the first ordinary hello after such a pairing and treats it as one that the pairing carried. For a computer that was paired before the app did this, that is the first hello with the new version. A kept id is never replaced by a later hello, so a computer can't take another one's id later. Only a new pairing starts anew. To show a computer's name for an id, the app takes the one paired computer that has it. If two have it, it means neither, because each computer names its own id and one of them isn't telling the truth or is a copy. The app then shows a short form of the id and no name. Without this rule, one computer's name could stand on another one's permission at the moment when the person signs it. Only a name depends on this. What is signed is the id.
- **`key_record`:** optional. Callosum sends this field and `key_record_seen` only to peers whose current roster class is `computer`; phones, simulators, apps and peers with no class get neither. A sender may send up to eight kinds to a supported computer. The four-kind limit applied only to builds before the eight-slot reader shipped on 16 November 2026; those builds are no longer supported. Callosum announces `msgsig_ed25519`, `vault_transfer_x25519`, `fleet_epoch_wrap_x25519`, `fleet_record_ed25519` and `bus_seal_x25519`. The bus seal public key comes from the vault's `kem:bus-seal:1`, with its vault generation as `version`; an absent key is omitted. The sender's operational public keys, each versioned separately: `keys` is a map from kind to `{pub, version}`, where `pub` is lowercase hex and `version` is that key's own version in the sender's vault. There is no record-wide generation: the vault versions each key on its own, so a single version for the entire record would be invented. Bounds: 1 to 8 kinds (a peer with no keys omits the field rather than sending an empty map); each kind 1 to 32 bytes of `[a-z0-9_]` (a repeated kind is a duplicate JSON key, refused as a malformed header under §5.0 before the bounds are read); each `pub` 1 to 256 hex characters and of even length; each `version` a canonical decimal: `0`, or digits with no leading zero, at most 2^63−1, as a string so Swift and TypeScript receivers compare it without floating-point rounding. An entry with any other field, or missing one, is out of bounds. A record over any bound is a protocol violation (`fed_limits_unsupported`) and is never partially accepted. The `key_record` object holds exactly `keys`: a record-level field added later belongs in a new hello field, which older receivers ignore, not inside this one. A receiver stores at most 8 kinds per peer across sessions, because an absent kind never clears; a new kind past that is not stored and is logged. The receiver applies each kind independently: a higher version replaces the stored key; an equal version with the same key changes nothing; an equal version with a different key drops that kind (the sender's counter went backwards) and is logged; a lower version keeps the stored key. **A kind absent from a hello changes nothing**, so a sender whose vault is unavailable, and which therefore announces no keys, never clears what its peers hold. The consequence is deliberate: a kind cannot be retracted by omission, only replaced by a higher version or cleared by re-pairing. The kinds in use are the five callosum announces, listed above; a new algorithm gets a new kind beside the old one rather than new bytes under an existing name. Trust: a record received inside a session with a peer the receiver holds as verified inherits that pairing's trust, because the session's Noise IK keys are what the pairing code authenticated. A record received from any other peer is not stored.
- **`key_record_seen`:** optional. For each kind, the version the sender currently holds of the receiver's key: a map from kind to version, with the same bounds as `key_record`'s kinds and versions. A kind absent from the map means "not held", never "version zero". It lets a machine restored from an old backup learn that a peer holds a newer version of a key than its vault can produce, and stop announcing that kind to that peer.
- **`hub`:** optional, sent only to peers whose current roster class is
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
  watches and sharing still work. Unpairing or completing a new pairing
  ceremony with the same key forgets that peer's agreement and pending choice.
  Holding a new pair's hub information this way needs no new hello field;
  older implementations that accept `hub` but predate the hold apply the
  generation and setter rules without waiting for agreement. A peer that
  predates `hub` ignores it under the unknown-hello-field rule.

  Once agreed, highest generation wins; on a tie, the lower `set_by`
  fingerprint wins. Equal generation and setter do not replace a choice.
  That holds however far ahead the generation is, and also for a receiver
  without a choice.

  A choice originated here raises the generation by one above the stored choice
  or, if higher, the private floor kept after leaving a hub. If that number would
  exceed the wire limit, the new choice gets the generation
  1,000,000,000 instead. Only a choice made on the computer itself may lower
  the generation by this rule. A receiver whose stored generation is
  1,000,000,000 or higher ignores one that is more than 1,000,000 above it: it
  keeps its choice, takes no pin, passes nothing on, doesn't count the pair as
  agreed, and logs a warning. The session goes on. So a computer that chose
  again doesn't take the used-up generation back from one that still has it.
  After one computer drove the generation to its end, the person unpairs that
  computer and chooses the hub once on each computer that took the generation.
  Computers with an ordinary generation, and those without a choice, follow by
  themselves, because the restarted count is above every real one.
  A choice of a different hub clears the previous pin. A winning choice that
  names the same hub (a higher generation, or a tie won by a lower `set_by`)
  keeps the stored pin, because the pin belongs to that hub's server, which the
  choice does not move. A pin is accepted only from the
  session of the computer named by the winning choice; forwarded pins, including
  a pin for a different hub, are ignored. An omitted pin withdraws a stored pin
  only when received from that hub computer's own session, with a choice naming
  the same hub; a forwarded omission retains it. A change to the `hub` a
  computer announces (its choice, or its own pin when it is the hub) rotates its
  computer sessions, as a changed key record does. A pin learned for another
  computer's hub is never announced, so its change rotates nothing.

  When an accepted announcement changes a recorded hub fingerprint, including
  a change to or from `none`, the receiver posts a local notice for the person.
  First learning a choice, changing only the generation, setter or pin, and
  making the choice locally do not post this notice. The notice identifies the
  authenticated sender, which may have forwarded the choice. `set_by` alone
  does not authenticate the computer that made it.
- **`hub_detached`:** optional top-level field in an ordinary session's hello,
  never a member of `hub`. A detached computer sends `"hub_detached":true` and
  omits `hub` to paired computers. Other senders omit the marker; receivers treat
  every value except JSON `true` as absent. It is not a feature bit and does not
  take effect on share or leaf-bridge sessions. A receiver applies it only to an
  authenticated, currently paired computer. It drops the sender's joined status
  and any stored conflicting choice, and disregards `hub` in the same hello
  without validating its members. A released receiver without the marker rule
  ignores the top-level field and sees no choice in a detached sender's hello:
  it does not change its choice but may keep stale membership.

  A detached receiver does not adopt hub choices or count peers as joined. It
  keeps only per-peer choice evidence and the highest valid generation for its
  private floor. A confirmed rejoin adopts the named computer's own current
  announcement, even if its generation is no higher than the retained choice.
  After rejoining, the computer omits `hub` to everyone except the named hub and
  aligned peers until a later confirmed selection commits here. A peer aligns
  by announcing the same hub in a session started after the rejoin, under its
  current pairing. A conflicting choice from an unaligned peer is kept as
  evidence, not adopted. Omission is not a clear, including for receivers that
  don't know about detachment. See [local hub discovery and choice](push-wire.md#local-hub-discovery-and-choice).
- **`lets_you_add`:** optional top-level list of classes the sender currently
  lets the receiving computer add here. Send the allowed subset of `app`,
  `computer`, and `phone` in that order; an empty list means no classes.
  Send it only to a currently verified local computer pairing, as classified in
  the roster, and only from a read of that pairing's current permission. Omit
  it if the permission cannot be read. An accepting hello may carry it before
  the responder knows the session kind; a share or leaf-bridge dialer omits it,
  and neither side uses it on those sessions. A receiver on an ordinary session
  ignores it unless the sender is a currently verified local computer pairing.
  Ignore unknown class names; a value other than a list of strings counts as
  absent. This is display information about the sender, not proof of permission;
  the actual pairing or introduction still checks permission as before. When a
  permission changes, renew just that computer's ordinary session (§3.5).
- A receiver accepts only the `key_record` and `key_record_seen` shapes defined above.
- The device class is set by pairing and read from the live roster, never from `hello`. An `app` is a calling-only peer. It does not receive or announce `hub`, `key_record` or `key_record_seen`, and cannot use the phone-only session assertion (§3.6.1) to mark its routes as a production build.
- Until both hellos are processed, only `hello` may be sent, or the initiator's `bye` in its place. Calls/catalog before negotiation completes are a protocol violation.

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
      "provides": ["person-wrote/v1"],   // optional; only toward phone, sim and app peers
      "concurrency": "module_managed", // serial | module_managed | stateless_parallel
      "tools": [
        {
          "name": "read",
          "description": "…",           // optional
          "execution_mode": "pure",     // pure | mutating | unfenceable
          "schema": { /* JSON schema, verbatim */ }
        }
      ],
      "management": {                  // requires mgmt-v1; optional
        "operations": [
          { "name": "usage.get", "kind": "query" },  // kind ∈ { query | mutate } (the subc daemon's vocabulary)
          { "name": "usage.watch", "kind": "query", "delivery": "watch" },  // only toward subscribe-v1 peers
          { "name": "upload.chunk", "kind": "mutate", "payload": { "max_bytes": 1048576 } }  // only toward framed-calls-v1 peers
        ],
        "config_schema": { /* JSON schema, verbatim */ }
      }
    }
  ]
}
```

**Conditional role shape.** `tools` + `concurrency` are required iff the module carries a ToolProvider surface; `management` stands alone for management-only modules. An empty `tools` array is no ToolProvider surface: it needs no `concurrency`, and a module carrying it with a management surface keeps that surface. A module MUST carry at least one surface (`tools` non-empty or `management.operations` non-empty after filtering) or it drops entirely. Drop granularity for management mirrors tools: unknown operation `kind` → drop the operation; non-string/invalid operation `name` → drop the operation; all operations dropped → drop the `management` surface (the module survives if tools remain). **Duplicate operation names within one management surface drop the whole module**, not the snapshot, even when an occurrence would otherwise be filtered for an unknown `kind` or `delivery`. Operation names follow the tool-name identifier rules with one extension: `.` is permitted (the CortexKit daemon's management operation names are dotted, as in `usage.get`). `management` entries MUST NOT be sent to a peer that did not advertise `mgmt-v1`. Receivers that never learned the field ignore it anyway under the unknown-field rule, but omitting it keeps snapshots minimal and honest.

**Management schema.** Senders include `management.config_schema` only for peers whose locally recorded roster device class is `computer`, because only those peers re-export it into a local manifest; phone, sim, app, and unknown-class peers receive operations without the unused module-authored schema. Receivers treat a present schema as opaque JSON under §5.0, not as protocol-defined numeric fields.

**Operation `delivery`.** A management operation MAY carry `"delivery": "watch"`, which marks it as a **watch operation**: one that is opened with `subscribe` (§8.9), never called with `call`. When `delivery` is absent the operation is unary, and its snapshot bytes are those of a catalog without this member. Rules:
- **Sender.** The serving side reads each local module's delivery marker from its subc manifest (`operation_delivery`, an open map from operation name to a delivery string). An operation is a watch only when its marker is exactly `"watch"` and it is a `kind:"query"` operation on the module's management surface; that is the only case in which the snapshot carries `delivery`, and its only value is `"watch"`. An operation whose local marker is any other value is shown as an ordinary unary operation without `delivery`. Watch operations go only to a peer with negotiated `subscribe-v1` (§6); a peer without it sees no watch operations at all, because it couldn't use them. Watch operations on a module whose management concurrency is `serial` (including omitted concurrency, which defaults to `serial`) are omitted even when `subscribe-v1` is negotiated. Exposure applies to watch operations exactly as to unary ones (operation axis, never-federate list).
- **Receiver.** On a session that negotiated `subscribe-v1` and whose peer announced a nonzero `max_subscriptions`, callosum retains query operations with `delivery:"watch"` and re-exports them on `fed:*` with the local module protocol's `operation_delivery` watch declaration (§8.9). Without the feature or the serving cap it drops them. An unknown delivery string, any other delivery value, or a watch-marked mutation is always dropped, as is an operation with an unknown `kind`.
- **Calls.** A unary `call` naming a watch operation is refused `fed_not_exposed` with nothing dispatched, whether or not `subscribe-v1` was negotiated, so a watch is never forwarded as a call that would hang until its deadline. The serving side judges this against its current local catalog. While it holds none (during its startup, or after the catalog could not be read), a call declared mutating is admitted without this check, through the §8.8 ledger, and a watch reached that way is bounded by the call's own `deadline_ms`. A call declared pure, or with no `mutating` declaration, is refused `fed_not_ready` with nothing dispatched instead (§8.3), because no catalog can confirm the operation does not mutate; the consent-key, own-declared-operation and batch-offer operations, whose mutability is fixed, are exempt.

**Operation `payload`.** A management operation MAY carry `"payload": { "max_bytes": N }`, which says it accepts framed calls (§8.1) whose raw payload is at most `N` bytes. When `payload` is absent the operation takes JSON calls only, and its snapshot bytes are those of a catalog without this member. Rules:
- **Sender.** The serving side reads each local module's declarations from its subc catalog entry (`operation_payload`, a map from management operation name to `{ "max_bytes": N }` that the daemon copies from the module's manifest), and joins them to the operations by name exactly as `operation_delivery` is joined into `delivery`. A declaration is shown only when it names a management operation the module declares, that operation is not a watch (§7.1 `delivery`), and `N` is an integer from 1 to 8 388 608 (8 MiB, §10); any other declaration is treated as absent. The daemon already refuses such a manifest at HELLO, so this is defense in depth. `payload` goes only to a peer with negotiated `framed-calls-v1` (§6); a peer without it sees the operation without `payload`. Exposure applies to the operation as usual; `payload` never makes an unexposed operation visible.
- **Receiver (callosum).** Callosum doesn't originate framed calls. It ignores a received `payload` member (unknown-field rule), and its re-exported operations take JSON calls only.
- **Calls.** An operation with a declaration still accepts an ordinary unframed JSON call. The serving side judges a framed call against its current local catalog, never against what the peer's snapshot said (§8.3).

**Module `provides`.** A module entry MAY carry `"provides": ["person-wrote/v1", …]`: the capability words that the module declares in its local manifest (`capabilities.provides`). It says what the module can do, never what this peer may call; that's the exposure's matter. Rules:
- **Sender.** Sends it only to peers whose locally recorded device class is `phone`, `sim` or `app`. The words are those of the module's present entry in the daemon's catalog, sorted, each once. A word that isn't 1 to 128 bytes of printable ASCII without whitespace is left out, and of more than 256 words only the first 256 are sent. Without a word the member is left out, and the snapshot's bytes are those of a catalog without it. `provides` never makes a module visible that has no exposed surface. A change of the words is a change of the catalog like any other.
- **Receiver.** A missing member means that nobody said anything: treat it like a module that doesn't provide the word. A member that isn't an array is ignored; so is each entry that breaks the rule above, and everything after 256 entries. None of that drops the module. Callosum doesn't put a received `provides` into the manifests that it re-exports.

**Operation `confirm`.** Reserved. A sender MUST NOT set it: the mark has no source until a module can declare which of its operations need its user's check. Rules:
- **Sender.** Omits the member. The daemon's `confirm_operations` list names the operations a trusted local app may confirm without a prompt (routine operations), which is not what this mark says, so it is never copied into a snapshot.
- **Receiver.** A value other than the JSON boolean `true` drops that operation, as a bad `delivery` does. A `true` from an older sender is accepted and ignored. The module's own `operator.confirm` remains the check.

- A receiver applies a snapshot iff `generation` exceeds the last applied generation for the peer's current incarnation; an unseen incarnation resets the expectation and any generation is accepted as the new baseline. Stale generations are ignored silently.
- **Identifier validation (receiver, during §7.2 filtering):** `module_id` and tool `name` MUST be 1–128 bytes of printable ASCII excluding `:`, `.`, and whitespace; entries failing this are dropped (module or tool respectively).
- **Unusable module entries:** a receiver drops a non-object entry, an entry with a missing, wrong-typed or invalid `module_id`, every entry carrying a repeated `module_id`, a module with repeated tool or operation names, or a module with more than 256 surviving operations. Repeated ids are detected before surface filtering, so an unusable copy cannot let another copy win; repeated names are detected before execution-mode, kind, or delivery filtering. Each dropped module entry produces one WARN log line. Dropping an entry never rejects the snapshot: the remaining usable modules still apply, even if none remain. Only an unusable catalog frame (wrong type, bad `generation`, non-object body, or `modules` that is not an array, including a missing `modules`) rejects it, subject to §5.0 strict-JSON validation and the explicit local-daemon protection caps in §7.2.

### 7.2 Exposure filtering in both directions

- **Before send (the serving side of future calls):** the snapshot contains only surfaces present in the profile's exposure allowlist for that peer: tools on the `tool` axis and management operations on the `operation` axis. It contains only modules with at least one exposed surface entry. An unverified peer's allowlist is defined as empty, so it receives an empty snapshot until the operator confirms it. An unexposed surface is not merely refused at call time; it is **invisible**.
- **Role fidelity:** the re-exported subc manifest advertises exactly the surface kinds that survived filtering: ToolProvider iff any tools, ManagementSurface iff any operations. It never advertises a role the filter emptied, and never advertises capabilities the relay cannot honor (`emits_push` is always `false` in v1, because the relay drops non-terminal push frames, §8.5).
- **Before typed decode (receiving side):** the body is handled as a **raw JSON document**. The receiver filters and translates: it drops unknown fields, unknown `execution_mode` and `concurrency` values (dropping the whole tool or module respectively), tools with non-string names, and module ids containing `:`. Only then does it construct the typed local `ModuleManifest` it sends in HELLO to its subc daemon. A newer peer's vocabulary cannot fail a closed-enum decode, because the closed enums are only ever built from the filtered document.
- **Catalog cardinality caps.** A re-exported catalog turns data a remote peer influences into local provider registrations. That is the trust boundary where one peer could exhaust the local daemon. The caps split into two classes with different obligations, because a sender can only be held to what it can compute:
  - **Class A: normative wire caps.** These are fixed protocol constants that the sender can compute:
    - at most **64** surviving modules per peer;
    - at most **256** surviving tools per module;
    - at most **256** surviving operations per module;
    - a raw `catalog` frame body of at most **1 MiB**, that is `min(negotiated max_body_bytes, 1_048_576)`; the smaller negotiated cap always wins. It is enforced at frame assembly (§5), after the `catalog` header is parsed and before any body byte is buffered. Strict-JSON parsing builds the whole document first, so the body bound is the only bound on parse allocation, and it also governs the incomplete-frame allocation for catalog frames.

    The sender can compute every Class-A quantity from its own exposed snapshot. A compliant sender MUST NOT emit a snapshot exceeding any of them (see sender suppression below). On receive, more than 256 surviving operations drops only that module with one WARN log line (§7.1), never the snapshot. The 64-module cap counts only modules that keep a usable surface after all module drops. The module-count and per-module tool-count caps stay whole-snapshot rejections, because they bound the local daemon's provider registrations and the tools registered in each provider; truncation would make routing order-dependent and let an attacker choose what survives. Those two caps and the pre-buffer body cap protect local resources and are §12 protocol violations. The resulting session close, through the ordinary session-loss teardown, withdraws that peer's existing re-exports until a later session delivers a compliant snapshot.
  - **Class B: receiver-local resource guards.** These are not sender obligations. They are the aggregate translated-manifest size this receiver would register for the peer (bounded by a local implementation budget), and any cross-peer aggregate re-export budget the receiver keeps. They depend on receiver-local serialization (the `fed:<fp>:` prefix, locally stamped trust and binding fields) that a sender cannot compute. Exceeding them is therefore never attributed to the peer as a protocol violation. The receiver refuses the snapshot as a local-resource refusal, with a stable health reason, a bounded structured log line and no §12 violation; incumbents are preserved for cross-peer budgets, and the receiver MAY keep the session open. A compliant peer within all Class-A caps will not trip a Class-B guard under the receiver's documented budgets; if it does, that is the receiver's capacity problem, not the peer's fault.
  - Caps count survivors, the entries that pass the drop filter above, so a peer is never penalized for future-vocabulary entries the receiver legitimately drops.
  - **Atomic validation, in order: Class A, freshness, Class B, apply.**
    1. Strict parse, filtering (including module drops) and every remaining Class-A check. A rejecting Class-A failure is a §12 violation that closes the session. Because this step runs first, it overrides Class B: a snapshot failing both classes is always a protocol violation, never a local refusal. Class-A validation runs before any stale-generation freshness discard, so an over-cap snapshot is a violation whatever its generation.
    2. The freshness (generation) check.
    3. The Class-B preflight, which can only produce a receiver-local refusal.
    4. Apply.

    Steps 1 to 3 complete before the receiver advances its last-applied generation or changes any provider state. A rejected snapshot leaves prior re-exports and the generation untouched. After a Class-A rejection, the session close withdraws the re-exports; nothing is partially applied.
  - **Serialized processing, per peer and process-wide.** At most one catalog body per peer may be assembled, queued or parsed at a time, with transport backpressure for the rest; the 1 MiB body cap bounds that one document. Every configured peer could otherwise parse a 1 MiB catalog at the same time, and the Class-B re-export budgets run only after the parse, so they don't bound the transient parse allocation. The receiver MUST therefore also enforce a documented process-wide bound on catalog bytes being assembled, queued or parsed across all peers; peers beyond it are backpressured at the transport. Callosum's process-wide budget is **8 MiB** of catalog body bytes. Hitting this receiver-local scheduling bound is never a peer protocol violation (it is Class B). **Clock credit:** time a peer spends waiting only on receiver-issued catalog credit counts against neither the §9 frame-assembly budget nor the staleness clock; both resume when credit is granted, so local contention is never misread as an assembly-budget violation. The process-wide bound MUST admit at least one maximum-legal catalog, and scheduling MUST be starvation-free.
  - **Sender suppression.** This makes the Class-A MUST concrete. A sender whose own exposed snapshot would exceed a Class-A cap MUST NOT send it. On entering the over-cap state, and on each session establishment while it lasts, it sends a fresh-generation empty snapshot instead. That withdraws its prior exposure honestly and stays wire-legal. It also reports a stable local health reason naming the dimension, the observed value and the limit. When the exposure fits again, the next full snapshot resumes normally. No new wire error is introduced. The body-byte cap is handled the same way: a snapshot whose serialized body would exceed `min(peer's announced max_body_bytes, 1 MiB)` is replaced by the fresh-generation empty snapshot. It is never sent, and never silently withheld.
  - This is observability and refusal, not an effect-ledger entry; the catalog has no ledger row.

### 7.3 Local re-export (behavioral requirements on the receiver)

Only a paired peer whose current roster class is `computer` may register
`fed:<fingerprint>:*` providers. An `app` or any other non-computer cannot
register providers by sending a catalog.

For paired `computer` peers only, reconnect-grace expiry leaves re-exports
registered as away. Every new call is refused locally with `fed_peer_away`, with
`ErrorBody.detail` `{ "machine": <roster name>, "away_since_ms": <u64> }`.
This origin-local not-sent terminal is minted before `begin_mutation`, seq
allocation and any `send_log` row; it never crosses the federation wire.
The last verified computer catalog is persisted locally so startup can restore
away providers. Reconnect clears away. Unpair, tombstone, verification loss and
a rejecting Class-A catalog violation (§7.2's normative wire caps) withdraw the
providers and discard the catalog.
Phones and sims retain their existing disconnect behavior.

- One loopback provider connection per (peer, remote module), with module id `fed:<fp>:<module_id>` and one HELLO each, under the subc daemon's reserved `fed:` module-id prefix (the owner nonce is callosum's own launch nonce). Unverified peers build **no** loopback providers even if they advertise a non-empty catalog.
- `concurrency` is copied through (role fidelity). The re-exported manifest carries no `trust_tier`, bindings, provenance or self signals: callosum leaves them unset rather than make claims about a module it can't observe. The remote's own trust claims are never copied. Consumers treat a `fed:` module as untrusted by its module-id prefix, not by a tier claim.
- Snapshot diff against current state: a new module is connected and sent HELLO; a removed module gets GOODBYE and its connection closes (consumers get a connection-granular GOODBYE); names that come or go, and changed descriptions and schemas, become a subc `catalog.update` on that module's connection. What the subc daemon freezes at HELLO needs a new connection and HELLO, because the daemon would reject the change in place or not hear of it: `module_version`, `concurrency`, the set of role kinds, and the kind or the delivery of a name.
- A module's new connection cuts off no running call. The old one stays in use, and takes new calls, until no call runs on it, for at most as long as a call may take (twice `default_deadline_ms` and 5 s). An open subscription doesn't count as a running call; it ends with the old connection as `module_restarted`. Meanwhile the old connection lists the newest snapshot, except for the names whose kind or delivery it can't change. The origin sets `mutating` (§8.1) from the newest snapshot all the same. The wait ends with the session, and a newer snapshot that needs no new connection ends it, too.

## 8. Tool-call forwarding

### 8.1 call

Header:

```jsonc
{
  "type": "call",
  "effect": { "incarnation": "6f0a…-uuid", "seq": 4711 },
  "module": "aft",            // bare remote module id (serving side's local id)
  "surface": "tool",          // "tool" | "management": selects the body contract and exposure axis
  "mutating": false,          // requires effects-v1: demands a ledger row before dispatch (§8.8)
  "confirmed_watermark": { "incarnation": "6f0a…-uuid", "seq": 4600 },  // optional, requires effects-v1 (§8.8)
  "deadline_ms": 300000,      // relative budget from serving-side receipt
  "framed": true              // optional, requires framed-calls-v1: body = u32 BE head length, head, raw payload
}
```

Body: the request body from the origin's loopback provider route, forwarded per §8.3.

- **`surface`.** `"tool"`: the body is the v1 tool-call contract (`{name, arguments, …}`), exposure checked on the `tool` axis. `"management"`: the body is the management contract (`{method, params}`), exposure checked on the `operation` axis against the parsed `method`; this requires the serving peer to have advertised `mgmt-v1`. The field is required on every call, with one compatibility exception. An origin talking to a peer whose hello lacked `mgmt-v1` and `effects-v1` omits `surface`, `mutating` and `confirmed_watermark`, and sends only tool calls in the original shape, with no `surface` field. A serving side treats an absent `surface` as `"tool"`. A value outside the known set is refused with `fed_bad_call`; it fails closed and is never guessed from the body's shape.
- **`mutating`.** Set by the origin from the surface's own mutability vocabulary in the peer's catalog snapshot. For tools it comes from `execution_mode` (`mutating` and `unfenceable` mean true). For management operations it comes from `kind` (`mutate` means true, `query` false): subc's `ManagementOperationKind` carries mutability, and a `mutate` operation crossing machines needs the ledger exactly as a mutating tool does. On an `effects-v1` session, `mutating` is required on every call, and `mutating:true` engages the §8.8 admission path. A name the snapshot does not list on that surface is sent as `mutating:true`: it may be a change the snapshot has not caught up with, and only a pure call skips the send log and the serving ledger, so a call goes out pure only when the snapshot lists it as pure. `mutating:true` MUST NOT be sent toward a peer that did not advertise `effects-v1`; the origin refuses locally with `fed_effects_unsupported`.

- **`framed`.** Optional boolean; absent means `false`, and any value other than a boolean is a header-schema violation (§5.0). `framed: true` is legal only on a session that negotiated `framed-calls-v1` (§6); on any other session it is a §12 protocol violation. It is named `framed`, not `binary`, on purpose: unlike a binary `call_frame` reply, the body is not wholly opaque, because the serving side must parse and authorize its JSON head. A framed body is:

  ```
  framed body:
    u32 head_len   (big-endian, unlike the little-endian fed-frame lengths; 1 ≤ head_len ≤ 65536)
    head           head_len bytes, a JSON object: the management call body {"method", "params"}
    payload        the rest of the body, raw bytes; MAY be empty
  ```

  The head is exactly the body of an unframed management call, with the same §5.0 and §8.3 rules. The payload is never interpreted, transcoded or re-encoded by the fed layer. A framed call is always `surface:"management"`; on another surface it is refused (§8.3). The whole fed-frame, head and payload together, must still fit the receiver's `max_body_bytes` (§6) independently of any per-operation limit. The framed-body-v1 vectors (`test-vectors/framed-body-v1/`) are normative for this layout and for the framed `call` header.
- `deadline_ms` is always **minted by the origin** from the per-peer profile setting `default_deadline_ms` (default 300 000; §13). The local loopback wire carries no deadline from the consumer, so the origin is the only place the number can come from. The serving side enforces it per §8.4.
- **Subscriptions are not calls.** A `call` is always unary: one request, any number of non-terminal relays, then exactly one terminal (§8.5). A held-open stream never travels as a `call`, because it would occupy a serving-side §8.7 execution permit until its terminal, and N of them would exhaust `max_in_flight` and starve every later call with `fed_busy`. Subscriptions instead have their own feature, frames, limits and flow control: §8.9, under the `subscribe-v1` feature (§6). A subscription holds no execution permit, no deadline and no ledger row. A unary `call` to a watch operation is refused `fed_not_exposed` (§7.1). Callosum originates `subscribe` for a claimless local caller's re-exported watch on a negotiated session (§8.9); it never represents that watch as a unary `call`.

### 8.2 effect: end-to-end correlation

- `effect_id = (origin_static_pubkey, incarnation, seq)`. The wire carries `incarnation` + `seq`; the **origin pubkey component is always bound from the authenticated session** (I5). No claimed-origin field exists, so forging another origin's ids is structurally impossible.
- `incarnation`: UUID v4 (lowercase, hyphenated), freshly minted and persisted before the store starts serving (§8.8). It is separate from the store incarnation used for pairing identity.
- `seq`: monotonic per effect incarnation, across all peers. JSON number; MUST be < 2^53 (fail-loud abort if ever approached). **Block reservation** keeps the store's counter durable without per-call fsync: the origin persists a reservation high-water in blocks of 1024, mints from RAM within the reserved block, and starts at the next unreserved block after restart. The first sequence in a new incarnation need not be 1.
- Baseline (sessions without `effects-v1`, and all pure calls): effect ids are minted and transported with **no send-log and no dedup ledger**. The serving side treats `effect` as an opaque correlation key with one uniqueness duty, scoped **per authenticated peer, across all of that peer's concurrent sessions**, not per session, because rotation and reconnect must not open a duplication window. A `call` whose `effect` equals one currently in flight, or one of the peer's most recent 4096 settled effects (bounded in-memory ring, not a durable ledger), is refused with `fed_duplicate_effect` and **never dispatched**. A correct origin never re-sends an effect id outside §8.8's reconciliation, so a duplicate here is always a peer bug or replay attempt. **Lifetime of the in-memory authority:** the ring is bounded by the serving process and by the peer's runtime registration. A process restart, and a full rendezvous withdrawal followed by rediscovery (which tears down and re-creates the peer's runtime), legitimately reset it. Session replacement, rekey, reconnect, and dormancy within one registration MUST NOT reset it; that is exactly the cross-session duplication window this rule exists to close. On `effects-v1` sessions, mutating calls move to the §8.8 durable ledger (which subsumes this duty with real dedup-with-recorded-outcome); pure calls stay on the ring.

### 8.3 Exposure enforcement: parse, check, re-serialize (normative)

The tool name lives **inside** the body (the v1 provider tool-call contract: `{ "name", "arguments", "progress_token"? }`). A separate tool field in the fed header would create a check-vs-use split (header says `read`, body says `bash`). Therefore:

1. The serving side parses the body under the §5.0 strict-JSON rules into the typed v1 tool-call contract — `name` (string), `arguments` (object), optional `progress_token`, plus a flatten-map that preserves unknown fields. A body that fails strict parsing (including duplicate keys at any level) → `fed_bad_call` error frame, nothing forwarded.
   **The one refused known field is `preset`** (subc-protocol 0.29 `ToolCallRequest.preset`). A preset is chosen by the session's owner and forwarded by its carrier, and a remote peer is neither. The forwarded call is also unscoped, so it can't be stripped instead: a multi-preset provider gives an unscoped call without a preset its local default, which can be more than the peer asked for. A body carrying `preset` at its top level → `fed_bad_call` naming the field, nothing forwarded. If federated tool exposure is ever wanted, the preset belongs on the expose entry and the serving side sets it, never the peer.
   **Numbers must survive re-serialization exactly.** The parsed object holds each number as a 64-bit integer or an IEEE double, so step 4 can change a number's value: `12345678901234567890123` would go out as `1.2345678901234568e+22`, and `0.10000000000000000555` as `0.1`. A body containing any number, at any depth and in any field, whose exact decimal value differs from that of its re-serialized form → `fed_bad_call` naming the number, nothing forwarded. A spelling change that keeps the value is not refused (`1E2` goes out as `100.0`, `-0` as `-0.0`). A peer that needs more precision sends the number as a string.
2. The exposure check runs against the **parsed** `name` + the profile allowlist for the session's peer (checked per call, against the *current* profile — a catalog snapshot the peer holds is never an authority for what is exposed now). An unverified peer's allowlist is defined as empty here too.
3. Not allowed → `fed_not_exposed` error frame. **The call must not touch the local subc daemon in any way** (no route open, no frame).
4. Allowed → the serving side **re-serializes the parsed object** and forwards those canonical bytes on the loopback route. **The executed body is that canonical re-serialization, not the peer's bytes:** member order, whitespace, string escapes and number spelling may differ from what the peer sent, and only the values are preserved (step 1 refuses a body whose numbers would not be). The checked object and the executed object are the same value by construction. For a framed call the executed body is the canonical re-serialized head plus the payload unchanged, re-framed with the head's new length and sent with `FLAG_BINARY` (see the framed paragraph below). Defense in depth with §5.0: strict parsing already rejects duplicate keys outright, and re-serialization guarantees that even a parser bug that let a divergent document through cannot ship bytes that differ from what was checked.
5. `module` not in the current exposed set for that peer → `fed_unknown_module`. A tool that was exposed but has since vanished from the local module's provides-list is **not** the fed layer's problem: the call forwards and the module's own typed error passes through verbatim, exactly as for a local call.

**A module whose sharing is not known yet → `fed_not_ready`.** A peer can hold an operator's approval for a module through a named sharing switch (push-wire.md, "Named sharing switches"). The approval only becomes exposure once the module declares what the switch covers, so it depends on the serving side's local catalog. After a restart a module can register some seconds after callosum starts, and until then its switches are unknown, not off. So a management call to a module the peer holds such an approval for (any approval other than off) is refused `fed_not_ready`, with nothing forwarded, while that module is missing from the serving side's last installed local catalog, or is listed there without a usable sharing declaration. Four automatic shares are different in the second case, because older versions of their modules are listed without them for good: `entorhinal/hub-move`, `prefrontal/alfonso-coordination`, `astrocyte/spending-figures` and `engram/backup-join`. For these, a listed module without the declaration is the definite answer that it doesn't share. If the serving side couldn't read the switches of a computer at its connection, it answers `fed_not_ready` in the same way for every module that a switch can share, until the read worked. This check comes after the call-shape, route and device-class checks and the never-federate list, and before `fed_unknown_module` and `fed_not_exposed`. The dispatch fence, the last check right before the call goes to the module, gives the same answer when this happens after the call was checked, and also when the permission for this operation changed after the check but the peer may make the call now. It is sent only before ledger admission and before the dispatch fence lets the call run. A switch the operator turned off, an unpaired or untrusted peer, and a declaration that no longer includes the share or the operation keep their definite refusals.

**Management calls get the same discipline.** For `surface:"management"`: strict-JSON parse of the body into the management contract: `method` (string, operation identifier rules including dots), `params` (object), and a flatten-map for unknown fields; parse failure → `fed_bad_call`. The step-1 refusals apply unchanged: a top-level `preset` (the management contract has none today; refusing it on both surfaces keeps a later contract version from opening the same hole) and any number that would not survive re-serialization exactly → `fed_bad_call`. Exposure check runs against the parsed `method` on the operation axis of the profile allowlist. A string exposed as a tool name never admits a management method, and vice versa; the axes are disjoint by construction. Allowed → re-serialize and forward on a `RouteTarget::ManagementSurface` loopback route. The check-vs-use guarantee is identical to tools: checked object and executed object are the same value by construction.

**Consumed services and the vault approver exception.** Modules callosum consumes
(`claustrum`) may expose static management operations to current roster computers,
except for these management operations for roster phones and apps:
`secret.home`, `secret.phone_keys_register`, `secret.deposit_keys`,
`secret.deposit`, `secret.approve`, `secret.list`,
`secret.copies_check`, `secret.copies`, `secret.delete`,
`secret.revoke_grant`, `manifest.approve`, `access.approve`,
`recovery.passkey_seal_phone`, `connect.describe`, `key.deposit`,
`connectors.list`, `manage.logout`, `manage.remove`, `manage.reactivate`,
`manage.set_plan`, `manage.set_charge_basis`, `manage.clear_condition`,
`manage.revoke_grant`, `manage.sync_resolve`, `manage.set_this_computer_only`,
`manage.secret_set_this_computer_only`, `manage.secret_edit` and `push.secrets_read`. Phones
deposit sealed secrets and post signed approvals straight to the vault, ask any
vault which computer holds the account's secrets, list the names of the keys and
passwords to change after a lost computer was removed, approve a bot's GitHub App
gaining a repository, approve a module's request for access to a vault item,
seal the vault's recovery passkey file after the person approves its card, and,
during a package review, see which connections a computer already has and add
a key typed on the phone (add only: never read, replace or delete), and, from
the Sign-ins and keys page, list a computer's sign-ins and keys and change one
there. An app does the same, except for the four operations below. With `push.secrets_read` a phone reads its own secrets for opening alerts
(push-wire §7.3). It is refused with `fed_link_not_quantum_safe`, before the vault
sees it, on a session whose hellos didn't carry the second key exchange (§3.11).
`connect.describe`, `key.deposit`, `manage.secret_edit` and `push.secrets_read` are for
phones only; apps never get them. The vault itself refuses a phone's `manage.*` change unless the
route carries `build_class: production` (release-build proof, §3.6.1). An app has no
such proof. A vault that offers `manage-desktop/v1` instead has the person verify it's
them on that desktop for each `manage.*` change; an older one refuses.
Each operation must still appear in the peer's effective exposure, and each call
checks the current roster through its `fed-phone:<fingerprint>` or
`fed-app:<fingerprint>` identity. An app gets these operations from the live
vault catalog and its Device Access switches, not through a static profile;
the forwarded harness is never `callosum-self`, the identity reserved for
callosum's own vault calls. Computer, simulator, and unknown
classes are refused for these operations, including after a phone is reclassed.
Other vault operations require a static profile assigned exclusively to roster
computers. Startup, CLI load/save, and live profile reload validate those assignments;
calls, subscriptions, and catalog generation recheck the current roster class.
Simulators and unknown classes receive no vault operations. All vault tools and
organization-grant vault exposures remain excluded. These operations do not admit
watches or share sessions; all vault entries in `share_operations` are rejected at
profile load. Computer-class module-route permission is not exposure authority,
and the never-federate list still applies.

**Callosum's own approval operations.** Callosum serves `callosum.consent_key_register`
and `callosum.consent_key_remove` (kind `mutate`), and `callosum.consent_key_status`
and `callosum.approval_key_standing` (kind `query`), without an entry in the
peer's exposure. The call-shape, mgmt-v1,
never-federate, mutability and ledger rules apply as to any management call.
Callosum rechecks that the peer is still allowed to call the operation just
before dispatch. All four are admitted
for a verified roster `phone` whose current session's release-build proof
verified (§3.6.1; routes carry `build_class: production`). A verified roster
`app` can call status, remove, standing, and the presence watch and answer
(push-wire.md), without build proof, but cannot register directly. The operations of a device's second key,
`callosum.tap_key_register` (kind `mutate`) and `callosum.tap_key_status` (kind
`query`), are admitted and offered like the status read, so an app can call both.
The presence request status query
is offered alongside the presence answer. It is served only by the computer
holding the request, on the approving device's own session, and is never
forwarded or re-exported. Without a current approval key that matches the
request's record for that pairing, the query returns `unknown`. Other peers,
including a simulator, a phone on a
session without a verified assertion, a computer, and a phone reclassed away from
`phone`, gets `fed_not_exposed`, exactly as for an unexposed operation, so the
exception reveals nothing. They are never forwarded to the local daemon: callosum
answers them from its own store. No local caller reaches them, and no expose
profile lists them. A session that qualifies finds the admitted operations under module
`callosum` in its catalog snapshot (§7.1); one that verifies its assertion after
its first snapshot receives a new snapshot listing them.

These operations manage approval keys. A phone registers a P-256 key held in
its hardware key store (the Secure Enclave on iOS, Android Keystore/StrongBox on
Android) that needs a fresh biometric or device-passcode check for every
signature. A paired Desktop uses the same key as for presence: a P-256 or
RSA-2048 key confirmed for its app pairing. Callosum keeps one key per pairing;
unpairing, re-pairing, roster retirement and the device's removal from the
account delete it, and it is never part of a trust export. Either device can
sign the same settings-change statement (`ck-config-consent/v3`; see
`test-vectors/config-consent-v3/` for phone samples and
`test-vectors/config-consent-v7.0/` for paired Desktop samples).

- `callosum.consent_key_register {"public_key": "<base64url>"}`: `public_key` is
  the uncompressed SEC1 P-256 public key (65 bytes, `0x04` prefix), unpadded
  base64url; `params` has no other member, except from an Android phone (below).
  The reply is
  `{"state": "registered" | "already_registered" | "replaced", "fingerprint": "<64 hex>"}`,
  where `fingerprint` is the SHA-256 of the 65 key bytes. Registering the key
  already registered for this pairing answers `already_registered` and changes
  nothing. A different key replaces the registered one (after a reinstall or a
  Keychain wipe) and answers `replaced`; the computer then tells the person with a
  user notice, "<phone name> registered a new approval key". A failed notice never
  undoes the replacement. It is kept and posted again until Agent Coordination takes it.

  **Android.** A phone with an Android proof (§3.6) sends exactly
  `{"public_key": "<base64url>", "chain": ["<base64url>", ...]}`. `chain` holds
  the certificates of the approval key in the form of the `pairing_attestation`
  frame: 1 to 10 non-empty DER certificates as unpadded base64url, the key's own
  first and the root last, together no more than fits into that frame's 16 KiB.
  The phone makes the key with the attestation challenge
  `SHA-256("ckapprove-attest-v1" || k)`, one hash, where `k` is its connection
  key: the 32 raw bytes of the static public key with which it opens sessions.
  Android fixes the challenge when the key is made, so the same chain serves for
  every computer. The computer uses the key of the calling session for `k`.

  The chain must show everything that a release proof must (§3.6), except that
  its certificates may have expired, and with two differences: the key of the
  first certificate must be `public_key`, and the key must ask the person before
  **every single use**. The hardware's own list must say so. A key that keeps
  this rule only in the software list, signs without asking, or stays unlocked
  for a while after the person confirmed is refused. The computer compares the
  serial numbers with its copy of Google's list, which it fetches first if the
  copy is older than a day, waiting 5 s at most. A copy older than 7 days
  doesn't count.

  Without `chain` the answer is `attestation_required`, with a chain that fails
  a check `attestation_refused` with the reason in `detail`, and without a usable
  list `attestation_unavailable`; push-wire.md has the reasons. No refusal
  changes the key that the phone has registered. A `chain` from an iPhone is a
  malformed request.

  An Android phone has an approval key only while its proof is **accepted**. When
  the proof is withdrawn, or a new pairing or an attest-only window replaces it
  with one that isn't accepted, the computer removes the key in the same
  transaction, as `callosum.consent_key_remove` does. It keeps the serial numbers
  of the key's chain, and also removes the key when Google's list names one of
  them later. The phone then reads `none` and registers again once it has an
  accepted proof. A certificate that was withdrawn stays refused, so in that case
  the phone needs a new key.
- `callosum.consent_key_status {}`: `{"state": "registered", "fingerprint": "<64 hex>"}`
  for the key registered under the calling device's current pairing, or `{"state": "none"}`.
  The phone reads it after connecting and registers when it sees `none` or a
  fingerprint that is not its own key's.

- `callosum.approval_key_standing {}`: reads whether the CortexKit service on
  this computer counts what the registered approval key signs. The reply is
  `{"approving":"<value>","fingerprint":"<64 lowercase hex>"}`, with the
  fingerprint of the registered key. `no_key` omits `fingerprint`. The local
  query `callosum.local_approval_key_standing` (push-wire.md) uses the same reply.
  The service keeps its own list of the keys that may approve:
  - `"counts"`: an approval with this key counts.
  - `"waits"`: a person still has to say yes to this key. The service asks after
    the first approval that this device signs, on the computer and on other
    devices that may approve. The app says that the key is waiting. It sends
    nothing to bring the question about.
  - `"not_listed"`: the service doesn't have the key, for example because a
    person said no to it. Its approvals don't count. The app registers the same
    key again only when the person asks for that, never by itself.
  - `"not_known"`: the computer can't say, because the service is older,
    didn't answer in time, or isn't available. Never read this as “doesn't count”.
  - `"no_key"`: no key is registered, so the computer does not ask the service.

  The service's list never changes `state` in `callosum.consent_key_status`:
  a key that the service doesn't have stays `registered` there, so an app that
  registers at `none` doesn't bring back a key that a person said no to.

  An app checks the catalog for this query and reads it when its page opens.
  The computer asks the service at each read for a registered key. An app treats
  an unknown `approving` value as `not_known` and ignores unknown reply members.
  The paired query has the same refusals as `callosum.tap_key_status`.
  See `test-vectors/approval-key-standing-v1/` for samples.
- `callosum.consent_key_remove {}`: deletes only the approval key of the calling
  device's current pairing without prompting. It answers `{"state":"removed"}`
  if a key was deleted or `{"state":"none"}` if none was registered. No other
  parameters or reply fields are defined. See push-wire.md for its watch effects.

Every successful register or status reply also carries `computer` (this
computer's static public key, 64 lowercase hex), `device_fingerprint` (the
calling device's fingerprint, 32 lowercase hex) and `pairing_id` (the calling
device's current pairing, `<incarnation>:<ceremony counter>`). These fields are
present even with `state: "none"`; `fingerprint` is absent in that state.
The device copies the three identity values verbatim into its signed statement.
After re-pairing, status returns the new `pairing_id` with `state: "none"`, so
the phone must register its key again or the paired Desktop must have its key
confirmed again before approving a card.

The signed statement is RFC 8785 (JCS) canonical JSON with exactly ten string
members: `v: "ck-config-consent/v3"`, `computer`, `device_fingerprint`,
`pairing_id`, `elicitation_id`, `plan_digest`, `base_revision`, `decision`,
`issued_at_ms` and `round`. The device copies `elicitation_id` and the plan fields
from the card it rendered; the id must equal the card id `consent.request`
returned to callosum, and the plan fields must equal that card's binding. The
signed `round` is the canonical decimal reopen count: an absent `round` on the
initial card is signed as `"0"`; after a reopen it is the decimal form of the
card's integer `round`, equal to `consent.answer.expectedRound`. Callosum checks
it against the answered card's round and retains its private `correlation` in
the binding, not in the statement. V1 and v2 statements are refused at the
`parse` check with reason code `signature`. The signer must be a phone with a
key registered using release-build proof (§3.6.1), or a paired Desktop with a
confirmed key. The pairing named in the statement must still be current.
The signature is DER ECDSA for P-256 or a raw 256-byte
RSASSA-PKCS1-v1_5 signature for RSA-2048, both with SHA-256 over the exact
statement bytes. Phones only use P-256.

A malformed key or params answers the module error `consent_key_invalid`; a store
failure, or a phone with no roster row, answers `consent_key_unavailable`. Both
change nothing.

**The second key.** A device with an approval key can register one more key that
signs without asking the person, for everyday lasting permissions only. No check
in this section accepts it.
`callosum.tap_key_register {"statement", "signature", "tap_key_signature"}` carries
a statement that the approval key and the second key both signed, and
`callosum.tap_key_status {}` reads the registration; push-wire.md ("A second key
that signs without asking") has both. An Android phone adds the second key's
`chain`, whose attestation challenge is `SHA-256("cktap-attest-v1" || k)` with the
`k` of the approval key. The second key ends in the transaction that ends the
approval key, and is never part of a trust export either.

**Framed management calls get the same discipline.** For a `call` with `framed: true` the serving side, before any admission state exists, checks in this order:
1. **Surface.** A framed call off the management surface (`surface:"tool"`) → `fed_payload_not_accepted`, before the body is read. Subscriptions cannot be framed. Share calls permit `framed: true` only under `share-v2` (§3.7, §8.10); any other `framed` member in a share header is a header-schema violation.
2. **Framing.** Splits the body into head and payload per §8.1. A body shorter than 4 bytes, `head_len` of 0 or over 65 536, a `head_len` longer than the rest of the body, a head that is not JSON, or a head that is not an object → `fed_bad_call`, nothing forwarded.
3. **Head.** Parses the head under §5.0 into the management contract exactly as an unframed body: duplicate keys, a bad `method`, a missing or non-object `params`, a top-level `preset`, or a number that would not survive re-serialization → `fed_bad_call`.
4. **Authorization.** Checks the head exactly as an unframed call: `fed_not_ready` for a module whose sharing is not known yet (above), `fed_unknown_module`, then `fed_not_exposed` on the operation axis against the parsed `method`, including the never-federate list and the watch refusal of §7.1. These come before the payload checks, so a peer learns whether an operation accepts payloads only for an operation it may call.
5. **Declaration.** An operation without a valid declaration in the current local catalog (§7.1) → `fed_payload_not_accepted`. While the serving side holds no local catalog (during its startup) no declaration is known, so every framed call that passes steps 1–4 is refused this way.
6. **Size.** A payload longer than the operation's `max_bytes` → `fed_payload_too_large`. A payload of exactly `max_bytes` is admitted.
7. **Mutability.** The §8.8 mutability-stale check, exactly as for an unframed call.

The framed refusals (`fed_bad_call` for steps 2–3, `fed_payload_not_accepted`, `fed_payload_too_large`) are answered before admission, like every refusal above: no ledger row, no execution permit, nothing dispatched, so each proves non-execution (§8.8 `not_sent`). **The executed body is the canonical re-serialized head plus the payload unchanged:** the serving side re-serializes the parsed head as numbered step 4 of §8.3 does for a JSON body, prefixes it with its own new big-endian length, appends the payload byte for byte, and forwards that framed body on the `RouteTarget::ManagementSurface` loopback route as a subc REQUEST with `FLAG_BINARY` set. A JSON call never sets the flag. The §8.8 ledger keys a framed mutating call by its effect id like any other; request bodies, framed or not, are never stored. The audit row records the method and the payload length (`payload_bytes=N`), never the payload bytes.

### 8.4 Serving-side execution context

- The serving side opens (or reuses) a loopback consumer route per (peer, module) with:
  - `BindIdentity` carries no project on peer call, watch and share routes. Legacy profile `bind_identity.project_root` values remain accepted and ignored. Session is profile-authored. Harness is callosum-stamped as `fed-<class>:<peer fingerprint>` using the authenticated peer's live roster class: `fed-phone:` denotes an operator-declared phone, `fed-sim:` an operator-declared simulator, `fed-app:` an operator-declared calling-only app, `fed-computer:` an operator-declared computer running callosum on any operating system (new pairings bind its machine id), and `fed-unknown:` a legacy NULL class. Fingerprints use the standard 32-character lowercase peer fingerprint. Nothing identity-like from the wire is consulted. Local operator gates admit only `fed-phone:`; simulators have same-user-accessible keys and do not convey operator authority. A profile still carrying `bind_identity.harness` fails to load with an error that callosum now sets it.
  - `consumer_identity` = callosum's own module id (`callosum`) and launch nonce, so the local principal is `reserved:callosum`.
- Callosum's own vault reads and watches carry no project and use the single self-bind constructor with harness exactly `callosum-self`, never a peer stamp. Callosum declares `bind-no-project/v1` in its registration manifest because its bind handlers do not read a route project. A vault re-export (`fed:<fp>:claustrum`) accepts binds and calls only from the daemon-attested `reserved:claustrum` principal, including after a reconnect.
- Per-call `corr` on that route is allocated locally; the (effect ↔ route corr) mapping is serving-side state, never on the wire.
- `deadline_ms` ∈ [1, 3 600 000] (1 h max — an unbounded deadline pins serving-side state; violation of the range is a §5.0 header-schema violation). It is enforced serving-side from receipt.
- **Terminal-winner rule (normative, race-free):** per effect, the serving side processes settlement events on one serialized path (monotonic clock); the first of {loopback terminal frame arrives, deadline expires, cancel-abort, partition/shutdown} wins and produces the single terminal `call_frame`. Everything after the winner is dropped for that effect, including a loopback terminal that arrives one tick after a `fed_deadline` was emitted (plus a loopback CANCEL for the abandoned corr when the winner was not the module's own terminal). Two implementations observing the same event order MUST emit the same terminal.
- Audit: successful allowed pure calls are counted in `read_summary` rows per (peer fingerprint, module, operation, UTC minute). All other events keep individual local audit records: timestamp, peer fingerprint, effect, module, tool name, decision (`allowed` | refusal code), terminal outcome code and duration. Mutating calls, refusals, errors, ambiguous outcomes, replays, subscription lifecycle, pairing and roster events are all recorded individually. All rows share the same hash chain in the managed store; arguments and result bodies are never recorded (I3/I4). This is local accounting only, not a wire change. Retention: the audit log is bounded, not append-forever. Rows older than `audit_retention_ms` (and, under storage pressure, beyond `audit_max_rows`) are pruned oldest-first in bounded batches. Each prune atomically advances a checkpoint seal (the pruned prefix's terminal row id and hash) that becomes the chain's verification root, so tampering with any retained row remains detectable. The seal itself is only as trustworthy as the local store: an attacker with store write access can re-seal, because the audit log is local evidence, not a remote-attestation surface. Pruning is fail-open: it never blocks or fails an append, a call, or an admission.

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

Body: the loopback frame body, verbatim (opaque). When `body_omitted:true`, `body_len` MUST be 0; a non-empty body is a header-schema protocol violation. An omitted replay is non-settling at the origin.

- A module response's loopback BINARY flag is relayed verbatim into `call_frame.binary`, alongside its unchanged raw body bytes. An unmarked response has `binary:false`. Error terminals, whether emitted by the module or minted by the federation layer, are always `binary:false`.
- `k:"response"` and `k:"error"` are **terminal** for the effect; anything after a terminal frame for the same effect is ignored. `push` / `stream_data` / `stream_end` are non-terminal relays (progress etc.) and MUST be forwarded in loopback arrival order. A call is unary (`push*` then one terminal); held-open subscriptions never use `call_frame`, and travel as §8.9's `open`/`notice`/`end` instead.
- Error taxonomy is two-layer, distinguished by code prefix:
  - **Federation-layer typed errors** are minted by callosum (or another implementation of this protocol), carry an `ErrorBody` JSON in the body, and have codes prefixed `fed_`:
    - Base codes: `fed_not_exposed`, `fed_unknown_module`, `fed_bad_call`, `fed_body_too_large`, `fed_busy`, `fed_duplicate_effect`, `fed_deadline`, `fed_cancelled`, `fed_target_unavailable` (loopback route died, module down, or a failure before dispatch), `fed_shutdown` (serving side closing), `fed_internal`, and `fed_not_ready` (a module whose sharing switches are not known yet, §8.3; sent only before admission and dispatch).
    - Effect ledger (`effects-v1`): `fed_seq_fenced`, `fed_outcome_expired`, `fed_ledger_full`, `fed_effects_unsupported` and `fed_peer_away`. The last two are origin-local and never on the wire; `fed_peer_away` is not-sent-class and carries `{machine, away_since_ms}` detail (§7.3). Also `fed_dispatch_ambiguous`, a control-class advisory: the serving side emits it for a ledgered effect whose local dispatch outcome cannot be proven (a lost loopback response, dispatch-task death, or an ambiguous late join). The ledger row stays `admitted` and is never settled with a fabricated outcome, so `fed_internal` is reserved for failures that provably happened before execution. Bye code: `fed_feature_downgrade`.
    - Share sessions (`share-v1`, §3.7, §8.10): `fed_share_clock`, `fed_share_expired_id`, `fed_share_id_conflict` and `fed_share_outcome_withheld`, carried only by `share_result`. Bye codes: `fed_share_replaced`, `fed_share_expired`, `fed_share_done`, `fed_share_unsupported_transport` and `fed_share_unavailable`.
    - Framed calls (`framed-calls-v1`, §8.3): `fed_payload_not_accepted` and `fed_payload_too_large`.
    - The second key exchange (§3.11): `fed_link_not_quantum_safe`, for a query whose answer may only cross a session that ran it. Only `push.secrets_read` of the vault gets it, and only paired phones may call that (§8.3). It proves non-execution.
    - Computer pairing (§3.8): bye code `fed_pairing_failed`, alongside §3.6's `fed_pairing_declined` and `fed_pairing_expired`.
    - Leaf bridges (§3.9): bye and `bridge_refused` code `fed_bridge_unavailable`, sent only on a leaf bridge or in `bridge_refused`, which also carries `fed_busy`.
    - Remote pairing (§3.10): `remote_pair_refused` codes `fed_pairing_declined`, `fed_pairing_expired`, `fed_pairing_busy`, `fed_target_unavailable`, `fed_not_paired`, `fed_not_allowed`, `fed_not_account_device` and `fed_class_not_allowed`. Remote ceremony `bye` codes are `fed_pairing_failed`, `fed_pairing_declined`, `fed_pairing_expired` and `fed_class_not_allowed`.
    - Reserved: `fed_ambiguous`.
   - **Effect-id disclosure:** ambiguity-class terminal errors that the origin mints toward its local consumer (`fed_partition`, `fed_deadline` and `fed_shutdown` on the origin side) include `effect {incarnation, seq}` in their message suffix, so the consumer or harness can later query `fed.effect_status`. This is a correlation contract between the origin and its local consumer, in local-loopback vocabulary, not a fed-wire obligation.
   - A pure call whose local dispatch task panics also receives a sanitized `fed_dispatch_ambiguous` terminal with no panic text or host detail, because execution may have completed before the panic and neither `fed_internal` nor any other not-sent-class code can prove non-execution.
   - **Module errors pass through, except for the reserved prefix.** `fed_` is reserved for errors the federation layer mints. If a module `ErrorBody.code` carries that prefix, the serving relay wraps it as `executor_error` with the original code and message in a serving-authored `detail`, and the module's own `detail` is dropped. Every other module error relays as the module's `ErrorBody` (`k:"error"`): its `code`, `message` and `detail` values are preserved, but the body is re-serialized from the decoded error, so its bytes need not match what the module wrote. An error body larger than the origin's `max_body_bytes` is replaced by the serving-authored `fed_body_too_large` error body. The origin reads `fed_` codes as proof of non-execution, so relaying a squatting code verbatim could settle a module that did execute as `not_sent`, and license a retry that runs its mutation twice.
  - **Pre-dispatch local errors are consumed, never relayed.** Verbatim passthrough applies only to errors a module emits on an established route in response to the forwarded call. Failures before dispatch are serving-side local matters: `route.open` and `route.bind` rejections, errors the subc daemon mints (`target_unavailable`, `module_reloading`, `config_divergence`, …) and connection failures. Their `ErrorBody.message` can carry local config diffs and paths, because subc's verbatim-relay rule exists to put exactly that detail in front of the local user. The serving side maps them to `fed_target_unavailable` (module down, reloading or unroutable) or `fed_internal` (anything else), logs the detail locally, and sends the remote peer only the sanitized code.
  - **`fed_target_unavailable` MAY carry a closed host-refusal hint.** When the serving host refused the loopback `route.open` with a retryable code for the whole local retry window, the error body MAY carry `detail: {"host_refusal": <code>, "host_reason": <reason>}`, so a peer can tell a host that is starting a module from one that cannot run it at all. Both fields are drawn from closed sets, and a value outside its set is omitted, never passed through:
    - `host_refusal` ∈ {`module_warming`, `module_reloading`, `target_unavailable`, `module_timeout`}: subc's retryable route-open codes.
    - `host_reason` ∈ {`declared_not_ready`, `required_capability_unprovided`}, only with `host_refusal: "module_warming"`, or `restoring`, only with `host_refusal: "target_unavailable"`: the module's data is being brought back from a backup, which can take hours, and it starts by itself after it. subc's reason vocabulary is open, so a reason added by a later daemon is omitted until this list names it.
    - Nothing else from the host's refusal crosses: not its message, and not the name of an unprovided capability, which states what is and is not installed on the serving machine.
    The hint changes no disposition. `fed_target_unavailable` stays proof of non-execution for an unledgered call (settled `not_sent` at the origin), and a ledgered effect gets this error only after the §8.8 `not_dispatched` proof row is durable (or an identical row is verified). A failed proof write, conflicting terminal, or completion-task failure MUST instead leave the call ambiguous; an unproven refusal still gets the §8.8 advisory. A receiver MUST treat an absent `detail`, an absent field, or an unknown field inside it as "no hint", and MUST NOT settle a change on the hint: whether the call ran follows from the terminal alone. The hint is for what a user is told, and for how long a sender keeps a change that is proved never to have run: with `restoring` it can wait for hours.
  - **`fed_not_exposed` MAY carry the vault-hold reason.** When the serving side's final dispatch fence refuses a `PHONE_VAULT_OPERATIONS` call for a remotely paired device whose per-peer vault hold (§3.10) is set, and the fence read that hold as set, the error body carries `detail: {"reason": "vault_hold"}` and a plain-sentence `message` saying a person at that computer must allow the device first. `code` stays `fed_not_exposed`, so the refusal remains proof of non-execution with the same disposition. A reader MUST NOT require `detail` and MUST NOT make a retry or settlement decision on it: older computers send none, and a store, lock or task failure at the fence also sends plain `fed_not_exposed` with no `detail`.
- On the origin side, terminal frames map onto the consumer's standard taxonomy: `fed_deadline` / session loss before terminal → the origin fails the local call as outcome-unknown class; `fed_not_exposed`, `fed_unknown_module`, `fed_bad_call`, `fed_busy`, `fed_ledger_full` and `fed_not_ready`, plus `fed_target_unavailable` and `fed_internal` when emitted provably before dispatch, are typed errors relayed to the local consumer verbatim. They are proof of non-execution (not-sent class); for ledgered effects see the exhaustive disposition table in §8.8.

### 8.6 call_cancel

`{"type":"call_cancel", "effect": {…}}` — best effort. Serving side relays a loopback CANCEL for the mapped corr; the call still settles with a terminal `call_frame` (the module's outcome, or `fed_cancelled` if the serving side aborted it before dispatch). A cancel for an unknown/settled effect is a no-op, never an error.

For ledgered calls (§8.8), cancel/deadline arms never abandon a dispatch that may already be executing: the fed terminal (`fed_cancelled`/`fed_deadline`) is emitted per the §8.4 terminal-winner rule, but the local dispatch runs to its own terminal and that outcome is persisted to the ledger — reconciliation and dedup then serve the truth ("the call you gave up on actually did X") instead of a fabricated certainty.

### 8.7 In-flight limits

`max_in_flight` bounds ordinary concurrent serving **execution** per peer — the count of
fed-owned local dispatches the serving side is actively running for that peer, not
merely admission decisions. Precisely:

- **One execution budget per authenticated peer static pubkey, across
  sessions.** Like the §8.8 ledger, the budget is keyed by the peer's static key,
  not by session. The current session's hello supplies the single `max_in_flight` budget; on
  redial the successor hello replaces it. Permits held by dispatches that outlive
  the old session are grandfathered and are not summed with the successor budget. The permit is owned by the **dispatch**, not the
  session — so a ledgered dispatch that outlives its origin session (§8.8 keeps it
  running to its truth) keeps holding its permit until it terminates or reaches
  its bound. A pure serving dispatch still running after a rotation close also
  keeps its permit until its own terminal or deadline (§9). Rotation detaches
  wire delivery without cancelling that dispatch (see §3.5, §9).
- **Answering a phone introduction.** A phone can answer the confirmation that
  its own `callosum.phone_introduce` is waiting for. While such a dispatch holds
  an ordinary permit, the serving side reserves one additional place per peer
  across sessions for an otherwise admissible `callosum.presence_answer` query
  when the ordinary budget is full. The phone may send this answer without
  waiting for the introduction to finish, even with `max_in_flight` of 1.
  No other query or change can use this place. All checks on the answer still apply.
- **Slot acquisition sits at a fixed point in the §8.8 admission order:** after the
  zero-dispatch checks (dedup-replay, expired-floor, fence, quota, exposure,
  body/surface validation) and before the durable `admitted` row write and
  dispatch. A dedup-replay, an expired/fenced/quota/exposure refusal, or any
  zero-dispatch answer acquires no slot (they never dispatch, so they consume no
  execution capacity). The pure/non-effects-v1 duplicate-ring path acquires a slot
  the same way, immediately before its dispatch.
- **Permit lifetime by call class:**
  - *Post-acquisition, pre-dispatch (both classes):* after acquisition the permit
    is owned by the admission attempt, not yet a dispatch, and the receipt-anchored
    call `deadline_ms` remains armed across this phase — so a stuck/never-returning
    admitted-row fsync cannot hold the permit forever. Ownership-transition events
    (commit/dispatch-start vs abort) MUST be serialized into exactly one transition:
    a pure call transfers ownership to its dispatch at dispatch start; a ledgered
    call transfers at the acknowledged admitted-row commit (where
    `ledger_dispatch_max` begins); otherwise — deadline, cancel, session loss,
    shutdown, or write failure resolving first — ownership transitions to released
    (exactly once) and dispatch is permanently suppressed. Events before
    acquisition release nothing (the zero-dispatch refusals never held a permit).
    An admitted-row commit observed after the release transition never
    dispatches: the serving side records the row `not_dispatched` with its audit
    in one durable write (§8.8, proven non-dispatch). Only if that write fails
    does the row stay admitted, in the orphan set.
  - *Non-ledgered (pure) call:* after dispatch begins the permit is held until the
    local dispatch reaches an observed module terminal OR is abandoned per the
    §8.4 terminal-winner rule (deadline/cancel/shutdown). Released exactly once.
  - *Ledgered mutating call:* after commit the permit is held until the local
    dispatch reaches its module terminal OR its `ledger_dispatch_max` hard bound
    (§8.8). A `fed_deadline`/`fed_cancelled`/`fed_shutdown` advisory does not
    release it — §8.8 keeps the dispatch running past the advisory, so the permit
    tracks that real execution, not the origin's patience.
  - Every pre-admission failure and every admitted-row-write failure MUST release
    the permit exactly once.
- **Shared-budget capacity is single-valued across sessions.** The successor
  hello's `max_in_flight` becomes the one capacity; the old and successor capacities
  are never summed. On a decrease, existing dispatch permits are grandfathered —
  never revoked — and no new acquisition succeeds until usage falls below the new
  capacity. An increase applies only to future acquisitions.
- At capacity, an excess `call` is answered immediately with `fed_busy` (typed,
  retryable-by-caller) with no durable admitted row and zero dispatch. The serving
  side MUST NOT wait for a slot (waiting just relocates the queue) and MUST NOT
  force-cancel an older in-flight effect to make room (a force-cancel cannot prove
  the local module stopped and manufactures orphan ambiguity; an admitted mutation
  cannot be un-admitted). For a ledgered mutating call this `fed_busy` is
  proof-of-non-execution — the origin durably settles the send-log row `not_sent`
  before delivering the refusal to its local consumer (§8.5, §8.8); it is not one
  of the four non-settling advisories.
- **Scope precision:** the budget is a ceiling on concurrently owned/tracked fed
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
- **Daemon drain.** From the moment the serving side's daemon announces that it
  will stop the module, a new `call` is refused with a zero-dispatch `fed_busy`.
  Ledgered calls already admitted finish, and the daemon waits for them up to its
  own limit. One of them can itself be waiting for a person's confirmation on the
  calling device, so two operations that start no module work are still served,
  and don't count as work the drain waits for: `callosum.presence_answer`, sent as
  a query or as a mutation, and `callosum.presence_request_status`. §8.9 has the
  matching rule for the presence watch.

### 8.8 The effect ledger

The origin uses the ledger only for calls with `mutating:true` on sessions where both hellos advertised `effects-v1` (§6). Pure calls are not serialized by the origin's mutating lane, though they are still subject to the §8.7 execution budget. A pure call does not create a serving ledger row, except in the unpinned fallback below.
Because the origin cannot rely on recovery of a pure-call outcome, session loss after a pure call was written but before its reply requires the origin's local error to identify that call with `[effect:<inc>:<seq>]` (§3.5), unlike an unwritten call's suffix-free terminal.

**Local target binding.** The serving side takes the daemon incarnation and module spawn from the same local catalog entry it checks for operation kind. Every forwarded unary route open, including a reopen before a resend, uses that pin. If `route.open` refuses the pin as `target_changed`, the serving side requests a catalog refresh. With proof that no attempt was forwarded, it replies `fed_target_unavailable` and records `not_dispatched` for a ledgered call. The daemon code is not sent over federation.

**Unpinned unary fallback.** If the daemon does not advertise `route-open-expect-target/v1`, or the catalog entry of a running module lacks either half of the pin because the daemon does not supervise that module, the serving side uses the effects ledger for an otherwise admissible forwarded call on an `effects-v1` session, even if the call was declared pure. While a module is starting or restarting, its entry lacks the pin too, and the fallback then covers only a call declared `mutating:true`. A call in the fallback is sent once on an unpinned local route without an SDK resend. A duplicate effect id cannot dispatch again; nothing here deduplicates a new id. The original declaration and origin-side send-log rules do not change. On a session without `effects-v1`, a unary call that would need the fallback is refused `fed_target_unavailable`. This fallback does not affect operations served in process.

**Reads of a restarting module.** If the daemon advertises `route-open-expect-target/v1` and the catalog lists the module as starting or restarting, a call declared pure is never sent unpinned and gets no ledger row, on any session. If the entry lists the operation as one that requires the ledger, the call is refused `fed_mutability_stale`. Otherwise it waits, holding its execution slot (§8.7), until the module is running again. The serving side then repeats its checks from §8.3 on, against the peer's current authority and the current catalog, and sends the call pinned like any other. The call ends as usual at its deadline, on a cancel or with its session, and frees its slot there. If the entry disappears, the call is refused as for a module the catalog does not list. If the module comes back unsupervised, so that its entry still has no pin, the call is refused `fed_target_unavailable`.

**Ledger scope.** All ledger state (fence, dedup rows, watermark, confirmed range set, orphan set) is keyed by the **authenticated peer static pubkey** plus the origin incarnation, never per session: the draining session, its successor, and reconnects all see one ledger. On an `effects-v1` session, `mutating` is required on every `call`; an absent field is a §12 protocol violation. The absent-field compatibility rule applies only to sessions that did not negotiate `effects-v1`. An exact durable-ledger hit blocks re-dispatch whatever the incoming call's `mutating` flag says: the ledger is one admission namespace per peer, and a ledgered effect id can never be smuggled past it as a pure call.

**Feature stability.** Once a peer's ledger holds any live row for an origin, `effects-v1` cannot be withdrawn for that pairing. A hello from the same static key that omits `effects-v1` while the origin holds unsettled ledgered effects is answered `bye {code:"fed_feature_downgrade"}` on the origin side: the origin refuses the session, keeps the rows `unknown`, and retries later. Proceeding silently would strand recovery with no legal `effect_status` path.

**Effects-ledger exception to audit retention.** The audit log never stores arguments or results (§8.4). The effects ledger differs out of necessity: it persists the opaque terminal body of **ledgered effects only**, including the unpinned serving fallback, because that body is the recorded outcome that dedup serves again. Call arguments are never stored. The trust argument: the ledger lives on the serving device, which executed the call and held the result anyway. Persistence extends how long the result is kept within the same trust domain; it never widens who can see it. Bodies are stored opaque, never parsed or logged, encrypted at rest only insofar as the store is, and pruned by watermark or confirmation, plus grace.

Bounds: per-peer ledger quotas (`max_ledger_rows_per_peer`, default 4096, and `max_ledger_bytes_per_peer`, default 256 MiB; both profile settings). When a mutating call would exceed either, the serving side first makes room: in the transaction that admits the call, it deletes a bounded number of the peer's oldest confirmed rows (step 7), although their grace isn't over. If that number is reached and the peer is still over a quota, it admits the call all the same, because the next calls delete the rest. Only if too few confirmed rows are left, it refuses the call before dispatch with `fed_ledger_full`. The refusal is typed and dispatches nothing; the origin reports it, and the fix is advancing the watermark or raising the quota. Byte-quota accounting is prospective and receiver-local: an admitted effect charges the negotiated per-call body cap as a worst-case reservation until its outcome is recorded (at its actual size) or the row is pruned or definitively abandoned. `fed_ledger_full` fires when settled bytes plus outstanding reservations plus the new reservation would exceed the quota. The byte quota is therefore a worst-case commitment for outcome bodies, not a meter of bytes stored so far: a peer whose negotiated body cap times its unresolved admissions reaches the quota is refused before dispatch even while stored bytes are far below it.

**Origin obligations (the send log):**
- Before the first network write of a mutating call: a durable (fsynced) `intent` row keyed by the effect id. After the write: mark `sent` (durability optional — recovery treats `intent` and `sent` identically). Before the local consumer sees any terminal: the outcome row is durable.
- **One ordered mutating lane per peer, across sessions.** The serving fence assumes that mutating calls arrive in seq order, and TCP keeps the order only within one session. So an origin MAY have several unsettled mutating calls toward a peer, but only on one session, and it queues them there in the order of their seq. It never writes mutating seq N+k on another session before every mutating seq ≤ N toward that peer has terminally settled, or the sessions carrying them have been declared lost and their effects entered recovery. Before it asks about an effect of a lost session, it makes sure that this session can write nothing more. During rotation, new mutating calls wait through the drain and redial; mutating seq N+k is not written on the successor until every earlier mutating seq ≤ N has terminally settled or entered recovery. Pure calls are exempt from lane ordering, but calls issued after the rotation trigger park for the successor rather than moving to another session during the drain. How many mutating calls an origin sends at once, and which of them wait for each other, is its own choice within the peer's `max_in_flight`. A refusal of one, such as `fed_busy`, says nothing about the others.
- The origin never auto-retries a mutating call post-send. Re-sends happen only via recovery reconciliation (below) or an explicit caller decision — and both are dedup-safe by construction.

**Start and restore boundary.** Each time a store starts serving, before opening any session, it MUST mint and persist a fresh effect incarnation for new outbound calls and a fresh `ledger_epoch` for inbound calls. Hello announces both values. Sequence numbers come from the store's counter (§8.2); the new incarnation, not a reset of the counter, prevents reuse of an effect id. The epoch advertised in hello is the serving ledger's proof boundary. A store cannot detect a rollback from the inside; minting both values on every start avoids reusing backed-up namespaces without needing to detect a restore. The store incarnation used for pairing identity does not change. Unfinished outbound changes keep their original effect ids for reconciliation. Resuming a snapshot that includes process memory does not start the store: if a peer answers a newly minted change's first send with `fed_claim_mismatch` or `fed_duplicate_effect` on the session that sent it, Connected Devices asks its local service for a planned restart, at most once per hour. This does not retry the refused change; if the symptom is not detected or the service cannot restart the module, restart Connected Devices manually after such a resume.

An app or phone that only sends changes MUST follow the same rule for its effect incarnation if an older copy of its store can ever come back while its device key stays: from a backup, a synchronised folder or a copy that a person made. Under a reused incarnation, it gives out effect ids that it had used after the copy was made, and the serving side answers a new change with the recorded outcome of the old one, without running it. An app or phone whose store the operating system keeps out of every backup and every move to another device MAY keep one incarnation.

**Serving obligations (dedup ledger).** Durable per-(peer static pubkey, origin incarnation) metadata: high-water mark, orphan set, confirmed range set, and **expired floor** (the highest seq pruned by retention). The serving ledger cannot vouch for misses from earlier epochs. The serving side MUST decide the ledgered calls of one session (steps 1 to 5 below) in the order in which they arrived, because step 3 refuses a call that a later one has overtaken. Before it answers a status question on a new session of the same peer, it MUST end the admission of calls that arrived on the old one. A call that is released before its dispatch, at its deadline or with its session, never dispatches later, even if its row is committed after the release. The origin's proof that a call never ran rests on this. Admission per mutating call, in order:
1. **Dedup:** exact recorded hit → re-send the recorded terminal (byte-verbatim body and the recorded binary flag), zero dispatch. The serving ledger persists the response's binary flag with its outcome body, including late outcomes recorded after an advisory. Error outcomes are stored and replayed with `binary:false`; stores upgraded from before binary-flag recording read existing outcomes as `binary:false`. A replay whose body exceeds the current negotiated cap sends an empty body with `body_omitted:true` and `binary:false`, without changing the stored outcome or its flag.
2. **Expired:** seq ≤ the expired floor (and not a recorded hit) → `fed_outcome_expired`, zero dispatch, never a fabricated outcome. (The floor stands in for per-row tombstones: anything at or below it was either settled-and-pruned or fenced when the floor advanced; a floor answer is honest for both.)
3. **Fence:** seq at-or-below the high-water mark → `fed_seq_fenced`, zero dispatch. (Unseen incarnation → fresh fence space; old-incarnation rows keep answering dedup until pruned.)
4. **Quota:** over either per-peer ledger quota, with too few confirmed rows left to delete → `fed_ledger_full`, zero dispatch. The new-call validation and placement in §8.11 run between the fence and this quota step.
5. **Execution slot (§8.7):** try-acquire one non-waiting execution permit from the per-peer-static-key budget. (The §8.3 exposure/validation checks run before quota, in the §8.11 receiver order, and are likewise zero-dispatch.) Failure → the serving side sends `fed_busy`, zero dispatch, no admitted row; the origin, on receiving it, durably settles its send-log row `not_sent` (proof-of-non-execution, §8.5). Every zero-dispatch answer (steps 1–4 above and the §8.3 refusals) acquires no permit; only this step, on the path that actually dispatches, does. Ownership pre-commit belongs to the admission attempt and transfers to the dispatch at commit, released only per the §8.7 lifetime rules.
6. **Admission row, then dispatch, then outcome row.** A durable `admitted` row is fsynced before local dispatch; the terminal outcome row is fsynced before the terminal `call_frame` is sent. Outcome-before-reply makes a clean ledger answer authoritative; admitted-before-dispatch makes the crash window enumerable — on serving restart, every `admitted`-without-outcome row joins the orphan set for its origin, and `effect_status` for exactly those effects answers `not_found` + `ledger_complete:false`. For every other in-epoch, in-retention effect the ledger's answer is complete: miss = proof of non-execution.
7. **Retention:** a settled row lives until the origin's confirmed settlement watermark or a confirmed range naming it passes it, plus a bounded reachable-time grace (per-peer profile setting `ledger_retention_grace_ms`, default 24 h); confirmation deletion waits for the same 24 h reachable-time grace as watermark pruning. A peer at one of its quotas loses that grace: then its oldest confirmed `recorded` and `not_dispatched` rows go at once (see the bounds above). This is safe because a confirmation is the origin's promise never to need the outcome again, and the expired floor, the confirmed ranges and the high-water mark still keep a repeated call from running. Watermark pruning advances the expired floor; confirmation deletion removes only `recorded` and `not_dispatched` rows and does not advance the expired floor. Orphan-set entries are pruned by the watermark rule only, never by confirmation (the origin advancing its settlement watermark past an orphaned seq declares it durably settled-as-ambiguous on the origin side — the serving side no longer owes an answer). **Retention is floor-bounded by the watermark co-definition:** a configured retention below the age of any unsettled effect would break reconciliation; callosum refuses such a configuration, loudly, at profile load or reload (it never clamps silently), and pruning never removes a row that neither the watermark nor a confirmed range has passed, regardless of the setting.

**Proven non-dispatch.** A serving ledgered call MAY transition from
`admitted` to terminal `not_dispatched` only with a proof covering every local
attempt: the SDK reports `never_forwarded() == Some(true)` and a typed
`not_sent_cause()` in {`RouteOpenRefused`, `RouteOpenAbandoned`, `RouteTargetPinUnsupported`, `BeforeQueue`,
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

Two proofs are local to the serving forwarder and need no SDK data. **Release
before promotion:** the admitted row committed, but the call that owned it was
released (deadline, cancel, session close or the owner's loss) before the
commit was acknowledged to it, so no dispatch task exists for the row and none
can start (§8.7). **Bind or scope failure before the SDK call:** the dispatcher
could not prepare the call's federated scope selector, or could not bind its
route to that scope, before making any SDK call.

A data-plane refusal counts only with the daemon-origin bit on a connection
whose strict numeric daemon version is at least 0.37.15, which strips that bit
from module frames. The SDK trusts `ConnectionInfo.daemon_ver` from the
daemon-written connection file used by the successful authentication handshake;
the version is not HMAC-covered, and same-user tampering with that file is outside
the local trust boundary. Every `OutcomeUnknown`, every `Module`, cancel, bound
expiry, and any possibly-forwarded earlier attempt is not a proof. In particular,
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
sent only after the proof is committed or an identical terminal verified. Store
errors and completion failures leave the admitted row and emit ambiguity. If a
deadline, cancel or session close already determined the response sent to the
origin, persist the late proof and its audit in one durable completion
transaction and send no second frame.
Bound expiry, and cancel or abort after the call's ownership transfer, never
derive a proof. A repeated effect id, including a
pure resend of an id previously admitted as mutating, MUST retain internal row
presence and receive
`fed_seq_fenced` with zero quota acquisition and zero dispatch, or
`fed_outcome_expired` at or below the floor; collapse the proof to complete
`not_found` only at the single/list status boundary in the answer order below.
Pure calls otherwise retain their in-memory path. No new wire word or hello
feature is introduced. Phone and older-origin recovery conformance remains a
release gate: complete `not_found` must settle `not_sent` only when the intent,
live hello and answer epochs agree, and must settle `ambiguous` otherwise.

**Ledgered terminal disposition (exhaustive).** Before consumer delivery, the origin durably classifies a ledgered effect's terminal as exactly one of:
- **`recorded`** — a body-present `response`, a module-originated `error`, a recorded replay, or the serving-recorded `fed_body_too_large` cap substitution (the cap-compliant terminal IS the recorded outcome, stored==transmitted).
- **`not_sent`**: a refusal that proves non-execution: `fed_claim_unsupported` (always before admission), `fed_not_exposed`, `fed_unknown_module`, `fed_bad_call`, `fed_payload_not_accepted`, `fed_payload_too_large` (§8.3), `fed_busy` (§8.7 step 5; no admitted row exists), `fed_ledger_full` (quota refusals precede permit, admitted row, and dispatch), `fed_duplicate_effect` (the cross-class collision below, refused before any admitted row or dispatch), `fed_not_ready` (§8.3: the serving side sends it only from checks that run before ledger admission and before the dispatch fence lets the call run, so the module never saw the call), and `fed_target_unavailable`/`fed_internal` only when emitted under the §8.5 provably-before-dispatch rule.
- **`ambiguous`** — `fed_claim_mismatch` (the effect belongs to a different claim), `fed_seq_fenced` (a fenced seq may be an admitted orphan whose outcome is unknown) or `fed_outcome_expired` (the effect may have been executed and pruned). Neither proves non-execution; neither is retried.
- **Unsettled, pending reconciliation** — the four non-settling control advisories `fed_deadline`, `fed_cancelled`, `fed_shutdown`, `fed_dispatch_ambiguous`, and any `body_omitted:true` replay: receipt MUST NOT settle the send-log or advance the confirmed watermark; §8.8 recovery reconciliation is the settler. `fed_dispatch_ambiguous` is reserved for a serving side that cannot prove whether dispatch executed.

`fed_duplicate_effect` is the non-ledgered duplicate-ring refusal, with one
cross-class exception: the effect namespace is shared across call classes (§8.2,
and the exact-hit rule above applies regardless of the incoming `mutating`
field), so a ledgered call whose effect is currently owned by an in-flight
non-ledgered call, or sits in the non-ledgered settled ring, is refused
`fed_duplicate_effect` before any admitted row is written or permit taken. That
refusal proves this ledgered call was never dispatched (hence `not_sent`
above). A ledgered duplicate of a ledgered effect still resolves exclusively
through recorded replay, fence, or expiry (steps 1–3) and MUST NOT be answered
`fed_duplicate_effect`.

The pure-call ring retains only effect ids, not terminal bodies or binary flags:
a settled pure duplicate receives the non-binary `fed_duplicate_effect` error,
not a replay of its original response. A durable mutating outcome resent as a
pure call still takes the exact recorded-hit path above, including its binary
flag when the body is present.

**Ledgered deadline and cancel (settlement honesty).** For ledgered calls, the §8.4 terminal-winner rule applies to wire delivery only. Deadline expiry, cancel and shutdown do not mint a recorded terminal: a `fed_deadline` recorded as the outcome would be a fabricated certainty that dedup would then serve forever. The advisory ends only the wire arm, and the local dispatch keeps running. **A module terminal that arrives after the advisory is not sent as a second `call_frame`, because the winner was already emitted, but it MUST be consumed, persisted to the outcome row, and used to release the §8.7 execution permit.** Dropping it, on a naive reading of §8.4's "later frames ignored", would make persisting the truth impossible and leak the permit.

The hard lifetime bound is `ledger_dispatch_max_ms`, measured from an absolute monotonic anchor at the admitted-row commit. It is a profile setting with default `2× default_deadline_ms` and a cap of 2 h; it is the fixed profile value (§13), not twice each call's own `deadline_ms`. The origin classifies its own timeout locally as ambiguous: `fed_deadline` toward the consumer, with the effect id attached and no ledger settlement implied.
- If the dispatch reaches its own terminal within the bound, the outcome row is fsynced as normal, and a late `effect_status` then serves the truth.
- If the bound expires first, the dispatch is abandoned with a best-effort loopback CANCEL, the §8.7 permit is released, the effect stays in the orphan set with `ledger_complete:false` (the module may or may not have mutated), and serving-side route and corr state is released.
- Cancel behaves identically.

**Cancel and deadline timing against admission:** until the admitted-row commit is acknowledged to the call (the §8.7 ownership transfer that starts its dispatch), a cancel or deadline may prevent dispatch entirely. A row that committed in that window is recorded `not_dispatched` (proven non-dispatch, below), or stays an admitted orphan if that write fails. After the transfer it cannot un-admit or suppress the dispatch; it only stops the wire arm, and the mutation runs to its truth.

**Confirmed settlement watermark.** `confirmed_watermark: {incarnation, seq}` on origin→serving `call` and `keepalive` headers, **destination-scoped**: "every ledgered mutating effect this origin sent to you with seq ≤ N in incarnation I has durable origin-side settlement (recorded, not_sent or ambiguous), and I will never need your recorded body for any of them again." Seq is minted globally across peers, so the watermark toward peer P covers only effects sent to P; gaps belonging to other peers are vacuously settled for P's purposes. Keyed per (peer static pubkey, incarnation) at the receiver. Monotonic per incarnation; a regressed watermark is ignored (restart windows legitimately replay older values). A receiver may keep a watermark in memory for a short time before it stores it (callosum: until its next write to that peer's ledger, 30 s at most). Losing it in a crash only keeps outcomes longer, and the origin sends its watermark again.

**Confirmed effects (`effects-v2`).** `confirmed_effects: [{incarnation, from, to}, …]` on origin→serving `call` and `keepalive` is a destination-scoped promise: every ledgered mutating effect this origin sent to you with `from ≤ seq ≤ to` in that incarnation has durable origin-side settlement, and the origin will never need your recorded body for any of them again. Seqs minted toward other peers in the span are vacuously confirmed. The field is omitted when absent. A present array MUST contain 1–64 entries, each with a UUID-format `incarnation` and inclusive safe-integer endpoints `0 ≤ from ≤ to < 2^53` (including `{from:0,to:0}`); an invalid entry, zero or over 64 entries, or any other per-frame schema bound failure is a §12 protocol violation, rejecting the entire frame before its watermark or call is applied. A valid confirmation is stored per authenticated peer and incarnation even if that frame's call is refused, replayed, pure, or its watermark is absent or regressed, but not if inbound admission is fenced. The receiver ignores ranges without a ledger high-water mark, clips each range to that high-water mark and above any expired floor, excludes `admitted`-without-outcome rows, absorbs gaps with no row, and merges adjacent or overlapping ranges. A merged set exceeding **64 stored ranges per key** makes the entire frame's `confirmed_effects` a silent ignore with no bye; its watermark and call still apply. Confirmation is an optimization, not a change to the confirmed watermark, high-water fence or expired floor. Stored ranges are evicted only as the expired floor advances, not when the watermark advances. A re-send of a confirmed seq never executes: while its recorded row remains during the grace it gets the exact recorded replay (admission step 1); after confirmation deletes the row it gets `fed_seq_fenced` while above the expired floor, then `fed_outcome_expired` once watermark pruning lifts that floor past it.

**`effect_status` / `effect_status_result`:**

```jsonc
{ "type": "effect_status", "effect": { "incarnation": "…", "seq": 4711 } }

{ "type": "effect_status_result",
  "effect": { "incarnation": "…", "seq": 4711 },
  "status": "recorded",          // recorded | not_found | expired | confirmed | busy
  "k": "response",               // present iff recorded: the recorded terminal's kind (response|error)
  "body_omitted": false,         // present iff recorded: true when the body exceeds the current negotiated cap
  "ledger_complete": true,       // honesty bit, see below
  "running": true,               // only with not_found and ledger_complete:false, see below; otherwise absent
  "ledger_epoch": "9b1d…-uuid" } // REQUIRED: the answering serving ledger's current epoch
```

- The serving side answers only from ledger rows belonging to the querying peer's authenticated static pubkey — no exposure gating needed (a peer can only ever read its own outcomes).
- Every `effect_status_result` carries the answering serving store's current `ledger_epoch`; absence is a header-schema protocol violation.
- `status:"recorded"` → the body carries the recorded terminal's body verbatim; `k` gives its kind. A recorded body larger than the current negotiated `max_body_bytes` (the origin shrank its cap since recording) is answered `status:"recorded"` with `k` set and an empty body plus `body_omitted:true` — the origin learns the outcome kind honestly and can re-negotiate a larger cap to fetch the body. `not_found`/`expired`/`confirmed` → empty body.
- **`ledger_complete` (honesty bit):** true iff the serving ledger can vouch that a missing outcome row means never-executed for this effect — false when the effect is in the orphan set, when the queried incarnation/seq range predates the current ledger epoch (post-restore), or after any pruning anomaly. `not_found` with `ledger_complete:true`, in retention, is proof of non-execution. `not_found` with `ledger_complete:false` means "I cannot know", and the origin records `ambiguous`, never `not_sent`.
- **`running` (optional):** `true` says that the change has no outcome yet because the answering process still runs it. The serving side sends it only with `not_found` and `ledger_complete:false`, and only while a dispatch of exactly this effect runs in that process. An `admitted` row left by a crash or by the `ledger_dispatch_max` bound never gets it. It MUST look at its running dispatches both before and after it reads the ledger, so that a change that ends in between isn't reported as lost. A receiver treats `false` like an absent member; `true` with any other status or with `ledger_complete:true`, or a value that isn't a boolean, is a §12 header-schema violation. Absent means that no outcome will come, or that the serving side is older and doesn't say. A receiver that doesn't know the member ignores it, so it needs no hello feature.
- **Limits:** Single and list status queries do not consume §8.7 serving execution permits. They share one per-peer sustained-rate token bucket (32/s, burst 32, fixed in the implementation) and a bound of 16 concurrently outstanding queries. An N-id list costs N tokens, charged per id, and exactly one outstanding slot; insufficient tokens or slots refuses the whole list with `busy`, with no partial debit. Single and list queries are not coalesced: two concurrent single `effect_status` queries for the same effect get two lookups and two frames; an id in flight both singly and in a list also gets two lookups and two frames. Duplicate ids across two concurrent lists likewise get separate lookups and reply frames, one per list. Over-limit/over-rate queries get `status:"busy"` (or a whole-reply `busy:true` for a list), typed for legitimate retry; a sustained flood after the bucket falls below one token is dropped without response, but a peer holding at least one token is answered `busy` rather than silenced (even for a list needing more tokens). Staleness handles a dead session. Recorded-body replays obey the negotiated cap per the rule above.
- `status` field values: `recorded | not_found | expired | confirmed | busy` (`confirmed` requires `effects-v2`).

**Holding an answer while the change runs.** The serving side MAY hold the answer to a status query, single or list, while a change it names is still running, for at most 3 seconds counted once from the query's arrival, however many of its effects are running. It then answers from the ledger by the rules below: `recorded` if the outcome was recorded meanwhile, otherwise what they give for a change without an outcome, with `running:true` if the dispatch still runs. Only a dispatch running in the serving process counts. An `admitted` row left by a crash or by the `ledger_dispatch_max` bound is answered at once, and so is every query once the session starts its rotation drain, the daemon has announced that it will stop the module, or the process shuts down. A held query was charged on arrival and keeps its outstanding slot, so the limits above are unchanged, and other frames of the session are served meanwhile. If the session ends, the query gets no answer. An origin MUST allow for this delay and MUST keep its own wait for an answer clearly longer than 3 seconds; callosum waits 10 seconds. This needs no hello feature and adds no wire vocabulary.

**List status query (`effects-v2`).** `effect_status_list` carries REQUIRED `query_id` and `effects: [{incarnation, seq}, …]`, 1–32 distinct ids in query order; each incarnation is a UUID-format string and each seq a non-negative safe integer. `effect_status_list_result` carries REQUIRED `query_id`, the answering store's REQUIRED `ledger_epoch`, and either `busy:true` with an empty `items` array and empty body, or `busy:false` with `items` in request order. Each item carries `{effect, status, ledger_complete, k, body_len}`: `k` is the recorded terminal's `response` or `error` kind only for `recorded` (the same field name as the single-result `k`; the `effects-v2` vectors pin it), `body_len` counts that item's included bytes (zero if none), and `ledger_complete` and the optional `running` keep the rules of the single result. Included recorded bodies concatenate in item order inside the negotiated frame cap. If a recorded body cannot fit the remaining frame space but fits a single reply under the cap, the item has `body_deferred:true` and no included body; re-ask it singly. `body_deferred` is distinct from `body_omitted:true`, which means the body exceeds the negotiated cap and cannot be sent on that session; neither bit may appear on a non-recorded item. A `confirmed` item has no body. The whole-reply `busy` is never per item; every reply, including `busy`, carries one ledger epoch and echoes its request's `query_id` verbatim.

**List correlation and answers.** `query_id` on both list types is a JSON unsigned integer in 0..2^53 − 1 like `seq`, exactly representable by JSON decoders; missing, non-integer, negative or out-of-range values are §12 header-schema violations. Every list reply, including whole-reply `busy`, echoes it verbatim; it is the sole request/reply correlation, never the item list. Reusing a `query_id` while its request is in flight on that session is a §12 protocol violation; reuse after the reply is sent is legal. Each queried id, singly or in a list, answers in this order: a `recorded` row → `recorded` with its recorded kind and body under the negotiated cap; `seq ≤ expired_floor_seq` → `expired`; an `admitted` row without an outcome → `not_found` + `ledger_complete:false`; a seq inside a stored confirmed range → `confirmed`; a `not_dispatched` row or a plain complete miss → `not_found` + `ledger_complete:true`. An unknown stored state is an error, never a complete miss. A range may include a seq that never had a row. On a session without negotiated `effects-v2`, every seq that would answer `confirmed` answers `expired` instead, including one that never had a row; recorded, floor and orphan answers are unchanged. The serving side never answers `not_found` + `ledger_complete:true` for a seq inside a stored range. Every per-frame schema bound, including list length, entry shape, `query_id` and the §5.1 aggregate body length, is a §12 violation; the stored 64-range-per-key limit instead silently ignores that frame's confirmations without a bye.

**Recovery reconciliation (origin, on reconnect or restart):** every durable non-terminal row (`intent` OR `sent` — the intent-durable-bytes-maybe-sent crash window is exactly why both) is queried via `effect_status` once the peer is reachable, and new mutating admissions toward that peer wait until this reconciliation completes (the recovery barrier applies on every reconnect with unsettled rows, including the first connect after an origin restart). Classification is epoch-conditioned:
- The origin persists the peer's advertised `(incarnation, ledger_epoch)` with each intent row. Every `effect_status_result` whose `ledger_epoch` differs from the live session's HELLO epoch classifies the row `ambiguous` (the answering store is not the one the effect was sent under — this applies to every status value, including `busy`, before any retry policy).
- `recorded` (same epoch, body present) → settle with the recorded outcome. `recorded` with `body_omitted:true` → not settled; the row stays unsettled until a session with a sufficient cap fetches the true body. Such a row doesn't hold up the reconciliation: the session opens all the same, and new mutating calls go out on it. The origin asks about the row once for each new session and not again within one, because the answer would be the same. A caller that still waits is told that the change ran and that its answer was too long, never that it didn't run. The row still stops the watermark of its incarnation, so an origin that lowers its cap should raise it again soon.
- `not_found` + `ledger_complete:true` → durable `not_sent` tombstone only when the answer's epoch, the live HELLO epoch, and the epoch persisted with the intent row all agree (provably never executed; the caller may re-invoke freely). A row whose persisted epoch is NULL (pre-epoch migration) or differs → durable `ambiguous`.
- `expired` or `not_found` without `ledger_complete` → durable `ambiguous` (surfaced, never auto-retried); unreachable → stays `unknown`, retried on next contact.
- `not_found` with `running:true` (same epoch) → the origin MAY leave the row unsettled and ask again, because the outcome can still come. Such a row doesn't hold up the reconciliation of the others. The answers end by themselves: the serving side stops saying `running` when the dispatch ends, at the latest at its `ledger_dispatch_max` bound, and holds each answer as described above, so an origin that asks one question after the other sends about one every 3 seconds. The client library keeps every such row open. Callosum keeps it open only while the local caller of the change still waits: the session opens, the caller goes on waiting up to its own deadline, and the next change to that computer waits, too. As soon as no caller waits any more, callosum takes the next such answer as `ambiguous`. An origin that doesn't use the member classifies the answer as `ambiguous`, as above.

**Asking on the session that carried the change.** An origin MAY ask for the outcome on the same session, for example when its own deadline has passed without an answer. A complete miss is proof there, too, because two orders hold. The serving side MUST admit a mutating call durably, or refuse it, before it processes a later frame of that session. Only while it starts a session MAY it answer status queries ahead of calls that arrived earlier, and it MUST NOT send its first `catalog` before that phase has ended. An origin that relies on such a miss MUST NOT send a mutating call before it has received a `catalog` on that session.

A complete miss covers only the epoch named in the reply: the query does not carry the epoch saved with the intent. Minting a fresh epoch on each start makes a miss for a pre-restart intent outcome unknown, even when the answering store reports a complete miss for its current epoch.

Settlement (any of recorded/not_sent/ambiguous) advances the origin's settlement watermark for that incarnation. The origin continues sending the final watermarks of settled earlier incarnations on keepalives so the serving ledger can prune them; each watermark ratchets only the incarnation it names. A regular keepalive comes only after 15 seconds without another frame and carries one of them, while an app can be open for a few seconds only, or never pause for that long. An origin SHOULD therefore carry the watermark of its present incarnation on each mutating call. An app or phone SHOULD also send one `keepalive` as soon as the recovery of a new session is complete, with the watermark of its present incarnation and, with `effects-v2`, `confirmed_effects` with one range from 0 to the watermark for each earlier incarnation, for the newest 64 at most. Otherwise the serving side keeps those rows, and the origin runs into its ledger quota. Within the current effect incarnation, absence of an intent row proves the intent fsync did not happen and the effect never left the machine.

**Serving-ledger regression tripwire (origin obligation).** Before classifying misses, a reconciling origin queries its highest `recorded`-state row for the peer at the live epoch (the sentinel). A same-epoch `not_found` + `ledger_complete:true` answer for an effect the origin durably recorded as settled at that epoch is proof of serving-ledger regression (rollback or corruption): the origin durably poisons that (peer, epoch), a mark that survives origin restarts and has no in-process clear. It then classifies subsequent misses at the poisoned epoch as ambiguous, never advances the watermark past the contradiction, and surfaces the poisoned state loudly in health. A peer presenting a new epoch (honest recreation) is unaffected. The mark does not by itself forbid a session at that epoch: a new change has a new effect id and is written once, and if its answer is lost, a miss is ambiguous. Callosum keeps the session to another computer closed until that computer presents a new epoch. The client library opens the session and reports the mark as an error in its log. Sentinel eligibility is recorded-state rows only (`not_sent`/`ambiguous`/pre-epoch rows never poison), and `expired` answers do not trip it (the floor is an honest answer).

**Local status op:** `fed.effect_status {incarnation, seq} → not_sent | recorded(outcome) | ambiguous | unknown` — a management operation on callosum's own manifest, for local consumers and harnesses; it is distinct from the wire exchange above. A missing send-log row is split by effect incarnation, the same proof boundary as the epoch conditioning above, and proves anything only for a change request. Pure-call effect ids are never logged, so a miss says nothing about a pure call, which may have run; its id can still reach a caller in an error suffix (§8.8, session loss). Every call the origin sends as pure is one the snapshot lists as pure (§8.1). For a change request, a miss under the current effect incarnation means the intent fsync never happened in this database, so non-execution is proven and the answer is `not_sent` (a caller retry is safe); in any other incarnation the store cannot prove the row was never present, so the answer is `ambiguous` — never `not_sent`, which would license a retry and risk double execution. A `recorded` answer carries `body_compacted` and, when present, `outcome_kind` and `outcome` (the recorded terminal body: its JSON value when it parses, otherwise a string). The local answer is capped at 1 MiB of recorded body: a larger body is left out and the answer carries `outcome_omitted:"too_large"` instead of `outcome`, so a caller can tell an omitted body from a recorded row that has none.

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
| `fed_admission_fenced` | possibly forwarded | The serving side's authority check fenced the call; the origin does not settle it as never sent on this code alone. Earlier callosum versions sent it for every call refused at the final authorization check. Now a call whose own permission changed gets `fed_not_exposed` or `fed_not_ready`, and this code remains only for a change of trust or membership under a session that is still open (§13). |
| `fed_bad_call` | never sent | The request, operation name, or call framing was invalid. |
| `fed_bad_route` | never sent | The local route had no usable tool or management surface. |
| `fed_body_too_large` | possibly forwarded | A request exceeded a frame size limit, or a remote result exceeded the receiving side's cap. |
| `fed_busy` | never sent | A call could not enter a local queue in time, or the peer refused admission at capacity or during rotation. |
| `fed_cancelled` | possibly forwarded | The caller cancelled, but the module may already have received the request. |
| `fed_claim_mismatch` | possibly forwarded | The effect is already associated with a different claim. |
| `fed_claim_unsupported` | never sent | The route attribution was not accepted, or the call could not carry its claim. |
| `fed_deadline` | possibly forwarded | The deadline expired before a result could be delivered. |
| `fed_dispatch_ambiguous` | possibly forwarded | Dispatch or recovery could not establish an outcome, or a replay omitted the result. |
| `fed_duplicate_effect` | never sent | The peer refused this invocation because its effect ID was already in use. |
| `fed_effects_unsupported` | never sent | The peer did not negotiate the ledger feature needed to send a change. |
| `fed_internal` | possibly forwarded | A local or remote processing failure occurred; this code does not identify the dispatch stage. |
| `fed_ledger_full` | never sent | The peer's execution ledger lacked capacity to admit the change. |
| `fed_limits_unsupported` | never sent | The peer did not advertise the required serving subscription cap. |
| `fed_mutability_stale` | never sent | The peer refused a call declared pure because the current operation requires ledgering. |
| `fed_not_authorized` | never sent | The local caller was not authorized to use the re-export. |
| `fed_not_exposed` | possibly forwarded | An exposure check refused the request; for watches this can happen after the module was asked to open the stream. |
| `fed_not_ready` | never sent | The serving side had not established the module's exposure settings, or the permission for the call changed while it waited to start. |
| `fed_not_sent` | never sent | Recovery proved that the module never received the change. |
| `fed_outcome_expired` | possibly forwarded | The serving ledger no longer retained the effect's outcome. |
| `fed_partition` | possibly forwarded | No usable session was available, or the session was lost before the outcome arrived. |
| `fed_payload_not_accepted` | never sent | The operation did not accept a framed payload. |
| `fed_payload_too_large` | never sent | The request payload exceeded the operation's advertised cap. |
| `fed_peer_away` | never sent | The peer was known but offline (§7.3). |
| `fed_seq_fenced` | possibly forwarded | The effect sequence was fenced and might belong to an earlier dispatch. |
| `fed_session_closed` | possibly forwarded | The serving session closed before a definite outcome was available. The origin leaves a change unsettled and asks for its outcome after reconnecting. |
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
in the message text. For the sentence that a person reads, the cause in
`detail.causes` tells these paths apart with `started`
([push-wire.md](push-wire.md#causes)); a program's own retries still go by the
class above.

See [local caller outcome examples](../test-vectors/local-caller-outcomes-v2/)
for sample local error bodies and their classes.

### 8.9 Subscriptions

This section applies only when both sides negotiate `subscribe-v1` (§6).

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

A `subscription_refused` becomes a local Error with its code unchanged. Callosum never resubscribes for a local caller, including after rotation or session loss: the caller decides when to reopen. The local shapes are pinned by `test-vectors/fed-reexport-watch-v2/`, generated through the production relay and the local module SDK.

**Ids.** The origin chooses the `id`. Within one session, every `subscribe` id MUST be greater than every earlier `subscribe` id on that session, refused ones included, so an id is never reused; a lower or equal id is a §12 violation. The receiver needs only one high-water mark per session plus its live set. Ids are scoped to the session: a successor session starts afresh. The serving side records the id before admission, so even a refused `subscribe` raises the mark.

**The request to the module (normative).** The `subscribe` body MUST be empty or exactly one §5.0 strict-JSON value; the serving side checks that and interprets nothing further. It then sends the module a held subscribe on the module's management surface whose request body is `{"method":<the header's op>,"params":<the subscribe body, spliced in verbatim>}`, with `{}` as params for an empty body. The method is always the header's exposure-checked `op`, so nothing in the body can select another operation (the §8.3 check-vs-use rule). A body that is not empty and not exactly one strict-JSON value is refused `fed_bad_call`.

The serving side pins a daemon-backed watch open to the same catalog entry it checked for watch delivery and uses that pin to close its local route. If the daemon advertises `route-open-expect-target/v1` but the entry cannot be pinned, or the daemon refuses a changed target, the serving side refuses the open with `fed_target_unavailable`. On an older daemon that does not advertise the capability, watch opens stay unpinned for compatibility. In-process watches do not use daemon routes.

**Admission (serving side, normative order).** The checks run in this order; the first that fails answers with `subscription_refused` carrying its code, and for every row but the last nothing reaches the module:

| # | check | refusal code |
|---|---|---|
| 1 | the peer is verified (the current authority, as for calls) | `fed_not_exposed` |
| 2 | the serving side's membership gate is open, no daemon drain is latched (a new presence watch is refused too), no rotation drain (§3.5) is under way, and the session is not closing | `fed_target_unavailable` |
| 3 | the peer holds no sharing approval for `module` whose switches are not known yet (as for calls, §8.3); an `op` on the never-federate list skips this row and is refused at row 7 | `fed_target_unavailable` |
| 4 | `module` is configured for the peer | `fed_unknown_module` |
| 5 | a local catalog is held and lists the module | `fed_target_unavailable` |
| 6 | the peer's exposure is determinate | `fed_target_unavailable` |
| 7 | `op` is exposed to the peer on the operation axis (an org-grant exposure takes precedence over the static profile, and an empty grant denies everything) and is not on the never-federate list. A consumed service additionally requires static operation exposure, current roster class `computer`, and route harness `fed-computer:` (§8.4); the eleven vault approver operations of §8.3 cannot be watched | `fed_not_exposed` |
| 8 | `op` is a watch operation (§7.1) | `fed_not_exposed` |
| 9 | the module's management concurrency is not `serial` (one held watch would take a serial module's only route credit) | `fed_not_exposed` |
| 10 | the body is valid (above) | `fed_bad_call` |
| 11 | a matching reopen credit or open-rate token was available, the peer is under `max_subscriptions`, and the module's watch route is under its cap (Limits, below) | `fed_subscription_limit` |
| 12 | the watch route opens and the subscribe request is delivered to the module | `fed_target_unavailable` |

- `subscription_refused` carries only a code, never a body or message; a check-12 failure's cause is not relayed either.
- Check 12 passes once the module's local route has taken the subscribe request. The local protocol has no separate acceptance signal, so the serving side cannot wait for one: a module that refuses the subscription answers its held request with an Error frame, which arrives after `open` and ends the subscription `end {reason:"module_error"}` (Ending, below). Check 12 itself fails only when the route can't be opened or the request can't be sent.
- After the request is delivered, the serving side rechecks the peer's authority. If it changed in the meantime (the peer lost verification or the operation lost exposure), the serving side unsubscribes the module and answers `subscription_refused {code:"fed_not_exposed"}`, or `{code:"fed_target_unavailable"}` when the module's sharing is no longer known (row 3), or when the permission changed in the meantime but the peer may open the watch again; no `open` is sent.
- `open` is sent only after the request was delivered and the recheck passed.
- Every refusal code above is proof that the subscription did not open. The codes come from an open set: a receiver keeps an unknown code (for example a later version's) as a string, never rejects it.

**Limits.** All three limits are kept per peer static key, across all of the peer's concurrent sessions (§3.5 allows two), and for the life of the serving process, so a reconnect resets none of them. Pending subscriptions (admitted, not yet `open`) count.
- **`max_subscriptions`** (§6, §13; default 16, range 1–64): the most live subscriptions the peer may hold. It is separate from `max_in_flight`, so held subscriptions never take capacity from calls.
- **Open rate:** a token bucket holding max(30, `max_subscriptions`) tokens that refills at 0.5 tokens per second (30 a minute). Each watch ended as `session_closed` gives the peer one credit for the same module and operation, valid for 60 seconds. Other end reasons give no credit. The peer keeps at most `max_subscriptions` credits, dropping the oldest first. A `subscribe` from a verified peer uses a matching credit if available and takes a token otherwise, even if a later check refuses it. Credits do not bypass admission checks or live caps.
- **Watch route cap.** Watches use a dedicated loopback route per (peer, module), never the route that peer's forwarded calls use (§8.4), so held watches can't take the route credits calls need. It carries the same `fed-<class>:<fingerprint>` harness stamp, and its bind-identity session is the peer's configured session with `#fed-watch` appended. Every held subscription takes one credit of the module's flow-control window: 1 for `serial`, 32 for `module_managed` and 1024 for `stateless_parallel`, by the module's management-surface concurrency (absent counts as `serial`). A route holds at most min(`max_subscriptions`, window − 4) live subscriptions, and at most 24 for a `module_managed` module, the watch lane the local daemon client keeps on such a route. So a `module_managed` module tops out at 24 at the largest `max_subscriptions`, and a `stateless_parallel` one at simply `max_subscriptions`. A subscription over the cap is refused `fed_subscription_limit` before anything is sent to the module. The route opens with the first admitted subscription and closes when its last one ends.

When a module's watch route goes idle, the serving side closes each bind identity and scope used across the peer's sessions, regardless of which session released the last slot.

**Cancel.** `unsubscribe` closes a subscription:
- before its `open`, it is answered `subscription_refused {code:"fed_cancelled"}`: no `open`, no `end`. Its pending slot is freed immediately. If the module request has not started, it is not sent;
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
| `module_restarted` | the module side was lost after `open`: the subscription was rejected when the serving side's daemon or module reconnected, the route was lost, or the module side closed for any other reason. Also sent instead of `not_exposed` when the operation lost exposure because the module's sharing switches are no longer known (§8.3): the module left the serving side's local catalog or has not published its sharing declaration again, as during a restart. The serving side MUST NOT open the module's stream again under the same subscription, because the notices in between would be missing without a sign. |
| `not_exposed` | an authority or catalog change took exposure away: a profile reload, an org-grant reconcile, the operator turning a sharing switch off, a module's sharing declaration no longer including the operation, or a catalog change after which the operation is no longer a watch |
| `revoked` | the peer lost standing while its session stays up: it is no longer verified, its membership was softly downgraded so it admits no new work, or its device class changed |
| `rotating` | session key rotation (§3.5): every subscription ends before the rotation drain starts |
| `draining` | the serving side's daemon announced a drain. A `callosum.presence_watch` that is already open stays open while a confirmation request for that one device is unanswered, and ends `draining` as soon as none is. |

- **Session gone.** When the session itself ends, its subscriptions end without any frame. A session ends on transport close, staleness (§9), a §12 violation, a bye, the peer's removal from the account (a tombstone) or a hard membership fence (its organization membership revoked outright), peer removal, or a key change (§13). Pending slots are freed immediately and no further module request starts. The serving side still unsubscribes every module side it started. Nothing persists across sessions: the origin resubscribes on its next session, sending its cursor again.
- **Origin guidance (non-normative).** After `lagged`, `module_restarted` or a session loss, an origin SHOULD do one full read of the data before it resubscribes, rather than subscribing twice in a row.
- Subscriptions don't count as busy work: they hold no §8.7 permit, and they never hold a daemon drain or a rotation drain open. A presence watch that outlives the drain notice doesn't either: it stays for a request that an admitted call may be waiting for, and ends with it.

**Audit and observability (serving side).** Following §8.4, the serving side appends an audit row when a subscription opens (`subscription_opened`), is refused (`subscription_refused`, with the code as its outcome) and ends (`subscription_ended`, with the reason as its outcome and the subscription's duration). The row's sequence number is the subscription `id`, and its tool name is the operation. `open` and `subscription_refused` reach the wire only after their row is written. Bodies are never recorded, and notices are neither logged nor audited. A subscription ended because its session is gone is recorded with the reason `session_closed`, which never appears on the wire. Callosum's health reports, per peer, the live subscription count and process-lifetime counts of `lagged` and `module_restarted` ends.

### 8.10 Share calls

This section applies only to share sessions, which a computer serves when it advertises `share-v1` (§3.7, §6).

This section is the serving side's half of §3.7: how a computer admits, dispatches and records a `share_call` so that it runs at most once per (phone static key, `share_id`, serving-store epoch). Named limits are in §10.

**Body and exposure (§8.3).** An unframed `share_call` body, or a framed call's head, is parsed under §5.0 into the §8.3 management contract (`method`, `params`, flatten-map), and re-serialized. A framed body is rebuilt with the canonical head, its new big-endian length prefix and the payload unchanged. These canonical bytes are what the digest covers and what the module receives. A body under four bytes, a head length of zero, over the §8.1 head cap or past the body, or a bad head is answered `error fed_bad_call` before lookup, without `never_ran`. There are two ways to allow a call, both judged by the peer's current authority: at admission, after it, and once more right before the call is sent. The first is the **access list**, when both of these hold:
- `(module, method)` is listed in the expose profile of the peer under `share_operations`;
- the ordinary §8.3 operation-axis check passes for that peer: its effective exposure (an org-grant exposure takes precedence over the static profile), the never-federate list, and the module being configured for the peer (`fed_unknown_module` otherwise).

The second is tried only if the access list doesn't allow the call. It is the **module's own declaration**, when all of these hold:
- `(module, method)` is on the fixed list `PHONE_SHARE_OPERATIONS`: `upload.begin`, `upload.chunk`, `upload.finish`, `upload.abort`, `upload.place` and `session.enqueue_user_message` of `occipital`, and `rooms.post` of `prefrontal`;
- the running module declares the operation for phones, by the same daemon-effective declarations that count on the phone's ordinary session (push-wire.md, "Device access for paired phones and apps");
- the peer's device class is `phone`, and the serving side holds an accepted proof of the genuine app that belongs to the phone's current pairing: an App Attest key, or an Android proof in the state `accepted`. A proof of an earlier pairing doesn't count, and neither does a withdrawn one;
- the person hasn't switched the operation off for this phone.

This way needs no entry in an expose profile, so the module needn't be configured for the peer either. The pairing's proof is weaker than the one that an ordinary session gives (§3.6.1). An iOS share extension can't use App Attest. It proves only that it holds the pairing key, and another build of the app on the same phone could hold that key too. That is why the list is fixed, and why the route of a share call never carries `build_class`.

If neither way allows the call, the answer is `fed_not_exposed` (or `fed_unknown_module`). It is `fed_not_ready` instead when the second way only can't be judged yet: the module is restarting, its declarations or the person's choices for the phone aren't loaded, the stored proof can't be read, or it is an Android proof in the state `waiting`. The final authority fence runs again at dispatch. Share calls are dispatched exactly like the peer's ordinary management calls (§8.4: the `reserved:callosum` principal and the `fed-<class>:<fingerprint>` harness stamp), so a share session can do nothing the peer's ordinary session can't. Existing consumed-service device-class and phone-only-operation restrictions (§8.4) still apply; other mutating operations reach only the device classes whose expose profile lists them.

Share sessions do not yet support org-bound transports: peers whose stored trust came from an organization grant (`OrgGrant` roster provenance), or whose policy requires an organization-authorized transport (the required org transport gate), are refused with `bye fed_share_unavailable` at the share hello and `fed_not_exposed` at call authorization.

**The record.** In the digest formula, `u64be` encodes a 64-bit big-endian unsigned integer. The serving side keeps one durable row per (peer static key, `share_id`), separate from the §8.8 ledger and outside its quotas. Each row holds a digest of the request (SHA-256 over `u64be(module byte length) || module UTF-8 || u64be(canonical body byte length) || canonical body`, including the re-framed canonical head and unchanged payload for a framed call), a state (`running`, `recorded`, `ambiguous` or `not_run`), an attempt number (1 on insert, plus 1 on each re-admission), the recorded outcome kind and body, a dispatch owner unique across process lifetimes, and its creation and settlement times. Per peer it also keeps a **prune boundary**, a UUIDv7 time that never decreases. A row is deleted only by pruning, and pruning advances the boundary in the same transaction. One process owns the store at a time. Every write to a `running` row is conditional on its owner **and** on `state = running`; a conditional write that changes no row is a failure, and its answer is `fed_dispatch_ambiguous`, never `never_ran` and never a module answer.

**Admission.** This transaction follows full body assembly. A request whose declaration was accepted before session expiry (§3.7) still enters admission if the body finishes within its assembly budget, even if the session lifetime has passed. One transaction, bounded as a whole (waiting for the store and committing) by `SHARE_STORE_BOUND`; if the bound passes, the session closes and the call's outcome is unknown. In order:
1. **Epoch.** Read the store's epoch inside the transaction. If it differs from the epoch the share session is bound to (§3.7), answer nothing and close the session. Dispatch and settlement use the store handle bound at admission.
2. **Lookup** by (peer, `share_id`):
   - a row with a different digest, in any state: `error fed_share_id_conflict`. A different module, canonical head or payload conflicts; heads that canonicalize identically replay. This says nothing about whether the original ran;
   - `running`: if its owner is live in this process, `in_progress`; otherwise mark it `ambiguous` and answer `error fed_dispatch_ambiguous`;
   - `recorded`: replay the recorded kind and body;
   - `ambiguous`: `error fed_dispatch_ambiguous`;
   - `not_run`: re-admit it (continue at step 4, with the next attempt number and a new owner).

   Replays run nothing, so no row cap, later exposure change or later payload-declaration change refuses them. Wire body caps and session budgets still apply before lookup.
3. **Boundary and window**, only for an id with no row: an id whose UUIDv7 time is at or below the peer's prune boundary is answered `error fed_share_expired_id` (it may have run and been pruned); otherwise an id whose time is more than `SHARE_ID_WINDOW` from the serving clock, in either direction, is answered `error fed_share_clock` with `never_ran: true`. Because every admitted id was within the window of the serving clock, a phone cannot push the boundary forward.
4. **Authority, exposure and payload.** First apply the current membership, verification and consumed-service authority fences (§8.4's device-class and phone-only-operation restrictions). A fenced peer gets `fed_not_exposed` without learning whether a module is configured. After those fences pass, check, in order: module configured (`fed_unknown_module` otherwise), operation exposed by the access list (`fed_not_exposed` otherwise). If either of these two fails, the module's declaration can still allow the call as above, and only if it doesn't is the failure answered, or `fed_not_ready`. Then, for a framed call only, a valid payload declaration for the operation in the local catalog snapshot captured for this call before the admission transaction (`fed_payload_not_accepted` otherwise), then payload length at most its `max_bytes` (`fed_payload_too_large` otherwise). Both payload refusals always carry `never_ran: true`: only no row or `not_run` reaches this step. The final authority fence at dispatch remains mandatory.
5. **Caps.** Every row of the peer, in any state, counts against `SHARE_ROWS_MAX`, and nothing is ever evicted to make room. The call also needs an execution permit from the peer's §8.7 budget, taken in one atomic step and only if, afterwards, at least one permit is still free for ordinary calls **and** fewer than `SHARE_PERMITS_MAX` share calls of that peer hold permits. This sublimit counts live permits, never `running` rows, so a stranded row blocks nothing. Permits already held are kept when the budget shrinks, as in §8.7. A peer whose budget is below 2 cannot run share calls at all. Any failure here is `fed_busy`.
6. **Insert or update** the row to `running` with the digest, attempt number and new owner, register the owner as live, then commit.

A refusal at steps 4 or 5 carries `never_ran: true` exactly when the lookup found no row or a `not_run` row: both mean no attempt of the id ever ran, and the same transaction decided it. The one exception is an attempt of the same id from a connection that was replaced and that hasn't ended: it can still reach the record and run. While there is one, every answer that would carry `never_ran: true` is `in_progress` instead. After any store error before or during the commit, the owner deregisters and ends without dispatching, and the session closes: the phone can't tell whether the commit landed, so the call is unknown. A row that did land is later found with no live owner and becomes `ambiguous`.

**Dispatch.** A framed share dispatch uses `FLAG_BINARY`, exactly as an ordinary framed management call (§8.3). The dispatch bound `SHARE_DISPATCH_BOUND` starts at the admission commit and covers the final authority fence, route setup and the module call. One owner holds the row and decides between the module's terminal and the bound; any later write fails its owner-and-state condition and does nothing.
- **A call that only a declaration allows** goes to the process that made the declaration, or to none. The final fence reads the stored proof again. The call is then sent once, on a route whose target is exactly the spawn, incarnation and effective declaration digest that allowed it, as on the ordinary session. If no such route opens, nothing was sent, and the answer is `fed_not_ready`. Every one of these answers leaves the row `not_run`.
- **The final fence** repeats the whole decision after the commit. If the phone may not make the call any more, the answer is `fed_not_exposed`. If it may, but something that the decision rested on changed since admission (the pairing, the proof, the access list, the switch, the declaration or the module's process), the answer is `fed_not_ready`. A call can then still wait for its turn at the module and for a route. When it has both, the decision is repeated without the read of the stored proof, whose withdrawal is noticed in another way, and nothing comes between it and the sending. The answers are the same, and all of them leave the row `not_run`.
- **Definitive non-dispatch** requires proof for the whole call. A failed final fence or a drain or shutdown before dispatch sends nothing. Neither does a call that still waits for its turn or its route when the bound passes: it ends there, and the answer is `fed_not_ready`. Once the call is handed over to the SDK, only the SDK's whole-call proof that no attempt reached the module (`NotDispatched`, as in §8.8) permits `not_run`. `Unavailable`, `Internal` and every other failure without that proof are ambiguous, even if route setup failed; a partial body write is ambiguous. The row becomes `not_run` (owner-conditional) and the answer is the matching code (`fed_not_exposed`, `fed_not_ready`, `fed_target_unavailable` or `fed_busy`), with `never_ran: true` when no earlier attempt of the id ran. If that write fails, the row stays `running` and the answer is `fed_dispatch_ambiguous`.
- Everything after the hand-over is ambiguous without that proof: when the bound passes, the serving side sends the module a CANCEL, the row becomes `ambiguous`, and the answer is `fed_dispatch_ambiguous`. A dispatch that dies leaves its row `running` with no live owner, which the next lookup or the boot sweep makes `ambiguous`.
- The permit and the process drain count are released exactly once on every path.

**Settlement.** The module's terminal is recorded and committed, owner-conditional, **before** its `share_result` is sent.
- A module error whose `code` starts with `fed_` is rewrapped under §8.5 before it is recorded, so a module can't forge a federation refusal.
- A terminal body larger than `SHARE_RESULT_BODY_MAX` is recorded as `error fed_share_outcome_withheld`: the module ran, and its answer isn't available.
- If the record can't be written, the serving side tries to mark the row `ambiguous` and answers `fed_dispatch_ambiguous`. It never sends an unrecorded terminal and never dispatches again. A settlement or `ambiguous` write that can't commit within `SHARE_STORE_BOUND` is abandoned, leaving the row `running` with no live owner, which reads as ambiguous.

**Restart.** At boot, every `running` row, framed or not, becomes `ambiguous`. Until the sweep succeeds the computer omits both `share-v1` and `share-v2` and answers share hellos with `bye {code:"fed_share_unavailable"}`. It retries a failed sweep every `SHARE_SWEEP_RETRY`. After success it advertises `share-v1` and serves v1 even if the local catalog has not loaded. It adds `share-v2` only once the catalog has loaded. A gate opening after the hello does not upgrade that session.

**Retention.**
- A row that is not `running` is kept at least `SHARE_ROW_RETENTION` after it was created. A `running` row is never pruned.
- Pruning runs in bounded batches. Each batch, in one transaction, deletes rows past retention and raises the peer's prune boundary to the largest UUIDv7 time among them, so a pruned id is still refused even if the serving clock later steps back. A full batch of either rows or bodies schedules the next batch without waiting for the periodic tick. A new-id refusal at the peer's row cap also wakes pruning; it doesn't admit the refused request.
- A recorded body is dropped `SHARE_BODY_RETENTION` after settlement, past the phone's `SHARE_RESEND_HORIZON`. The row keeps its state, and a later replay of a `recorded` row without its body answers `error fed_share_outcome_withheld`.
- Removing a peer and re-pairing it under the same key keeps its rows and boundary.

**Drain.** A process drain stops new share admissions the moment it starts. A share call between admission and settlement counts in the process drain. Share calls never count in an ordinary session's rotation drain (§3.5).

**Audit (§8.4).** Each attempt appends `allowed` at admission and `settled` at settlement; refusals append `refused` as for calls. The row's incarnation is the full `share_id` and its sequence number is the attempt number, so neither two ids from the same millisecond nor two attempts of one id collide.

**Answer codes.** What each code a `share_result` can carry means, and when the serving side sets `never_ran` on it:

| code | meaning | `never_ran: true` |
|---|---|---|
| `fed_share_clock` | the id's time is outside `SHARE_ID_WINDOW` | always |
| `fed_not_exposed`, `fed_unknown_module` | exposure refused (step 4, or the dispatch fence) | when no attempt ran |
| `fed_not_ready` | the phone's choices, a module's declarations or its process aren't available yet, or what allowed the call changed before it was sent; the phone can try again | when no attempt ran |
| `fed_busy` | a cap refused it (step 5), or a drain came first | when no attempt ran |
| `fed_target_unavailable` | dispatch carries the SDK's whole-call non-dispatch proof | when no attempt ran |
| `fed_payload_not_accepted` | framed operation lacks a valid current payload declaration (step 4) | always |
| `fed_payload_too_large` | payload exceeds the current operation limit (step 4) | always |
| `fed_bad_call` | invalid framing or management head/body; decided before the record is read | never |
| `fed_share_expired_id` | the id is at or below the prune boundary: it may have run | never |
| `fed_share_id_conflict` | the id already names a different request | never |
| `fed_dispatch_ambiguous` | the outcome cannot be proven | never |
| `fed_share_outcome_withheld` | the module ran; its answer isn't available | never |

### 8.11 Agent claims

This section applies only when both sides negotiate `on-behalf-v1` (§6). On such a session only, a `call` header MAY carry `on_behalf_of`.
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

1. Detect the retired `deferred` member by presence, including `null`. A marked
   call can replay or receive a fence answer but cannot admit new work.
2. Enforce the negotiated-feature rule: `on_behalf_of` without `on-behalf-v1`
   is a §12 protocol violation.
3. Read the ledger, floor and fence in §8.8 order before checking a new claim.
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
   If the marked effect is fresh, refuse it with `fed_bad_call` before admission.
4. For a new call only, refuse malformed or unknown claims and **any claim from
   a non-`computer` peer** with `fed_bad_call` before admission. The session lives.
5. Apply §8.3 body, exposure, payload and mutability checks.
6. A flow/run claim to a provider not declaring `scope-federated/v1` is refused
   `fed_claim_unsupported`, with no ledger row or claim-budget spend. Agent and
   worker claims to such a provider use legacy claimless provider behavior.
   Declarations come from local `catalog.list` `capabilities.provides`. Every
   claim scope (agent, worker, run, flow or origin-only) is created
   `stamp_required`, so the daemon refuses a route opened under it to a target
   that no longer declares the capability, such as a replacement registration
   (`federated_stamp_required` at route open, before anything is sent), rather
   than running the call unstamped.
7. Find/create the claim scope and install a carrier naming the provider's
   daemon-verified principal, permitting it to open onward routes under this
   scope to Cingulate only, before dispatch. Any placement failure answers
   `fed_busy`, never falls back to the base scope, takes no permit, writes
   no row and does not change the ledger quota. Claim scopes are children of the
   pairing's base, use fresh random refs, persist while idle, and end in the same
   apply whenever that base ends or re-epochs. Routes close after 60 seconds idle;
   scopes do not.
8. Only now, for a mutation, check the ledger quota, acquire the §8.7 permit and
   write the admitted row; then dispatch. Pure calls skip ledger admission and
   quotas but still need the execution permit. No execution permit is held
   across placement.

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

### 8.12 Call origin facts

This section applies only when both sides negotiate `call-origin-v1` (§6). A `call` on such a session may carry `origin`, a closed object:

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
its stamped `agent_id` if present. The existing local refusal rules remain in
force. Without `call-origin-v1`, the sender uses the old wire shape: no `origin`, and no new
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

- Each side sends `keepalive` when it has sent nothing for its own advertised `keepalive_interval_ms` (default 15 000). Keepalives ride **inside** the Noise channel, encrypted and indistinguishable from data on the wire; there is no plaintext ping at any layer.
- **The staleness clock counts any completed authenticated inbound frame**: a fully assembled fed-frame, or a whole Noise transport message for a partially assembled fed-frame that is making progress within its assembly budget. A busy session therefore never expires. The staleness window per direction is `3 × peer's advertised keepalive_interval_ms`; §6 range-checks the interval, so the window is bounded to [3 s, 180 s]. Time in which a side slept counts as silence. A side whose timers stand still during sleep SHOULD look at its sessions when it wakes up and close those that were silent for longer than their window as stale, because the peer has given them up by then.
- **Assembly budget (against an authenticated slow-loris):** a fed-frame, once its first bytes arrive, MUST complete within `max(60 s, L / 32 KiB/s)`, where `L` is the frame's declared length on the wire (`4 + header_len + 4 + body_len`, counting each length field once it has arrived), and a peer's total buffered incomplete-frame bytes are capped at `max_body_bytes + 64 KiB + 8` (one maximal frame). Exceeding either is a protocol violation. A frame of up to 1.875 MiB gets the 60 s floor; a larger one must keep arriving at 32 KiB/s on average, so a 16 MiB frame gets 512 s. Otherwise a peer dripping one byte per keepalive interval would hold a buffer open forever, with each drip resetting the staleness clock.
- **Overdue adjudication.** When the receiver first observes that the staleness window has passed, it does not close at once: it may finish reading at most one outer record already in flight, within a 50 ms grace measured from that first observation. Only a record that completes and authenticates inside the grace with non-empty plaintext renews the window, from its authentication time. Readiness, EOF, partial or unauthenticated bytes, and empty records never do. Otherwise the session closes as stale. This tolerates a receiver that was briefly not scheduled while the peer's traffic sat unread; it does not lengthen the window for a silent peer.
- **Echo (`echo-v1`).** A keepalive isn't answered, so a side that has slept can't tell from it whether the session still works, and a frame it now reads may have waited in its own buffer since before it slept. On a session that negotiated `echo-v1`, `keepalive` therefore has two optional members, each a string of exactly 32 lowercase hex characters. `echo` asks: the sender MUST choose a fresh random value for every request and MUST have at most one request open; a new request withdraws one that is still unanswered. `echoed` answers: the receiver of a request MUST send a `keepalive` with the same value in `echoed` as soon as it can write a frame, ahead of frames it has queued but never inside one it is writing. If several requests wait, it answers the newest and MAY leave the others unanswered. Only a `keepalive` whose `echoed` equals the open request's value answers it. One `keepalive` MAY carry both members, and neither changes the other members' meaning. A receiver MUST ignore a malformed value, and an `echoed` that answers no open request, like an unknown member; neither is a protocol violation. How long to wait for an answer is the asking side's choice, but the answer can't arrive before a frame that is already on its way in either direction has ended.
- On staleness expiry, the local reaper is the **authoritative partition classifier**:
  1. Mark the peer partitioned; close the Noise session + TCP.
  2. **Origin duties:** close every loopback **provider** connection for that peer (`fed:<fp>:*`); subc's connection-granular cleanup delivers a deterministic route GOODBYE to every local consumer. For a non-ledgered outbound effect, terminate the local call as outcome-unknown. For a ledgered outbound effect, terminate only the local-consumer and wire arm (`fed_partition`, effect id attached). The durable `intent` or `sent` row MUST remain unsettled (`unknown`), the confirmed watermark MUST NOT advance, and §8.8 recovery reconciliation remains the only durable settler. "Fail the effect" here means the consumer arm, never a durable ledger settlement.
     For a verified `computer` peer, §7.3 supersedes provider teardown: re-exports remain registered as away after reconnect grace, and new calls return `fed_peer_away`.
  3. **Serving duties:** for non-ledgered in-flight inbound effects, send loopback CANCEL, close the peer's loopback consumer routes, and drop the (effect↔corr) state. **Session loss does not cancel ledgered dispatches.** Session teardown detaches wire delivery only: a live ledgered dispatch keeps running to its module terminal or its `ledger_dispatch_max` bound, its outcome row is persisted as normal (a later `effect_status` serves the truth), and it keeps its §8.7 execution permit until then. The (effect↔corr) mapping for those dispatches survives the session.
  4. If this side is the dialer, begin redial backoff (§2.1). On reconnect, hello and full catalog snapshots re-establish everything; unsettled ledgered effects resolve through §8.8 recovery reconciliation.
- `bye` (`{"type":"bye","code":…,"message":…}`) is the graceful variant: receiver stops sending new calls, in-flight effects settle or fail with `fed_shutdown`, then teardown as above without the staleness wait. **Exception:** `fed_rekey` and `fed_rekey_needed` follow §3.5 rotation instead: they do not fail in-flight effects with `fed_shutdown`, run the teardown above, close loopback provider connections, or emit route GOODBYE. A pure serving dispatch still running at rotation close is not cancelled and sends no loopback CANCEL on session end; without a wire to write to, it holds its §8.7 permit until its own terminal or `deadline_ms`.
- **Restart announcement.** A `bye` with the code `fed_shutdown` on an ordinary session MAY carry the member `"restarting": true`: the sender stops now and expects to be back within a minute. Only the value `true` counts. A receiver MUST ignore every other value, and the member on a `bye` with another code or on another kind of session, like an unknown member. A sender that doesn't announce a restart MUST leave the member out and MUST NOT send `false`. The member changes nothing about how the session ends. A receiver that dials MAY show the computer as restarting, for 60 s at most and only until a session is up again, and MAY retry every 2 s in that time instead of backing off.

  ```json
  {"type":"bye","code":"fed_shutdown","message":"","restarting":true}
  ```

  Callosum sends it to devices of every class when the core service's first drain notice to it gave the reason `restart` or `reload`. After any other reason, or without a notice, nobody knows when the computer is back, so the member is absent. A computer that receives it does nothing with it.
- Terminal revocation codes identify their subject and MUST NOT be conflated:
  - `fed_tombstoned` means the **recipient** peer was removed. The sender emits it when that remote peer's tombstone becomes authoritative, after synchronously closing new origin and serving admission. Callosum also sends it to a device of any declared class when the computer unpairs it or the account lists it as gone. It applies to ordinary and share sessions, including post-hello refusals. A setup that is cancelled before a refusal can be sent can still end without a `bye`; the device then hears it at its next direct dial, as does one that was offline when it was unpaired: the responder sends the code immediately after message 2 instead of hello (§3.3). The device knows the computer sent it because the handshake proved the computer's key. A device with an authoritative tombstone gets no bytes on a new connection. Suspension, temporary absence from the account list and profile replacement are not removals.
  - `fed_local_membership_fenced` means the **sender's** own organization membership was hard-fenced (for example, because it was compromised). The recipient is healthy; the sender emits this code after synchronously closing new origin and serving admission.

## 10. Limits and DoS posture (consolidated)

| bound | default | where |
|---|---|---|
| outer record len | ≤ 65 535 hard | protocol constant |
| fed-frame header | ≤ 65 536 hard | protocol constant |
| fed-frame body | 16 MiB, profile setting, per-direction via hello | negotiated |
| `catalog` frame body | min(negotiated body cap, 1 MiB), enforced pre-buffer | protocol constant (§5, §7.2) |
| serving execution permits per peer | 64, profile setting, via hello — held through ledgered post-advisory dispatch | negotiated (§8.7) |
| re-exported modules per peer | ≤ 64 surviving | protocol constant (§7.2 Class A) |
| tools / operations per re-exported module | ≤ 256 / ≤ 256 surviving | protocol constant (§7.2 Class A) |
| catalog processing concurrency per peer | 1 body assembled/parsed at a time | receiver (§7.2) |
| catalog processing bytes process-wide | documented bound across all peers; excess backpressured | receiver-local (§7.2 Class B) |
| aggregate re-exported modules across peers | receiver-local budget; incumbents preserved | receiver-local (§7.2 Class B) |
| handshake timeout | 10 s | constant |
| first-record (preface) timeout | 3 s from accept to the connection's first 32 bytes; dialers send msg1 as soon as the TCP connect completes, so this closes only silent or trickling connections, unanswered | responder |
| msg1 rate limit | 6/min, burst 12 per source (an IPv4 address, or an IPv6 /64; an IPv4-mapped IPv6 address is its IPv4 address) | responder |
| concurrent half-open handshakes | 32 global | responder |
| concurrent half-open handshakes per source | 5, same source keying, checked before the global cap | responder |
| relay pipes of unpaired devices in their handshake | 1 per device, 32 in total, QR pairing (§3.6) and remote pairing (§3.10) together; a new one of the same device ends an older one that waits for message 1, and a grant beyond the total is dropped | responder |
| sources tracked for the per-source limits | 4096, of which at most 64 IPv6 /64s from one /48; at the cap a new source is refused unless an idle source with a full msg1 bucket can be forgotten | responder |
| established sessions per peer key | 2 (simultaneous dial or a successor arriving while a rotation-byed session closes; the byed session is not established; a share session never counts, §3.5) | both |
| pre-auth memory | 1 outer-record buffer per half-open conn | responder |
| fed-frame assembly timeout | `max(60 s, declared frame length / 32 KiB/s)` per frame | both |
| buffered incomplete-frame bytes per peer | max_body_bytes + 64 KiB + 8 | both |
| settled-effect dedup ring per peer | 4096 entries, in-memory | serving |
| deadline_ms | ≤ 3 600 000 | serving |
| framed call head | 1 – 65 536 bytes | protocol constant (§8.1) |
| declared payload `max_bytes` per operation | 1 – 8 388 608 (8 MiB); the whole frame is still bounded by the receiver's `max_body_bytes` (default 16 MiB) | module manifest, checked by the daemon and the serving side (§7.1, §8.3) |
| session rekey | 2^32 sent msgs per side or 24 h age | message trigger: either side (responder signals `fed_rekey_needed`); age trigger: dialer only |
| rotation drain deadline from trigger | `ledger_dispatch_max_ms + DRAIN_SETTLE_BUDGET_MS` (1 s) | both (§3.5) |
| live subscriptions per peer | 16, range 1–64, profile setting, announced in hello; pending ones count | serving (§8.9) |
| subscription open rate per peer | bucket of max(30, `max_subscriptions`) tokens, refilling 0.5/s; one token per `subscribe` without a matching reopen credit | serving (§8.9) |
| live subscriptions per (peer, module) watch route | min(`max_subscriptions`, window − 4), and at most 24 for `module_managed`; `serial` modules refused | serving (§8.9) |
| relay queue per subscription | 32 notices or 256 KiB; overflow ends it `lagged` | serving (§8.9) |
| notice frames waiting to be written per session | 8, written only when no other frame waits | serving (§8.9) |

**Share-session limits.** These are the only place their values are written; §3.7 and §8.10 refer to them by name.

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

**Leaf bridge limits.** These are the only place their values are written; §3.9 refers to them by name.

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
| introductions | 1 live per pair; 30 days from their start | deleted afterwards | introducer (§3.12) |
| introductions received | 50 undecided and 500 rows per introducer; 30 days from the open | further opens get `refused` with `too_many` | introduced (§3.12) |
| introduction repeat | every 10 minutes while the side is `waiting`, and after each reconnect | | introducer (§3.12) |
| introduction questions | 5 per introducer per rolling 3600 s | further ones stay `waiting` with `person` | introduced (§3.12) |
| `computer_links` | 50 fingerprints | a longer list is a violation | both (§3.12) |
| `BRIDGE_FIRST_BYTES_WAIT` | 15 s after `bridge_ready` | the first record carrying leaf bytes | hub computer (§3.9) |
| `BRIDGE_LEAF_CONNECT` | 5 s after the leaf's first bytes | the hub computer's TCP connect to its leaf port | hub computer (§3.9) |
| `BRIDGE_READY_WAIT` | 10 s after the hellos | how long the bridging computer waits for `bridge_ready` | bridging computer (§3.9) |
| `BRIDGE_REQUEST_TTL` | 30 s after sending | how long a `bridge_request` can be answered by a bridge | bridging computer (§3.9) |
| `BRIDGE_ACCEPT_WINDOW` | 10 s after `bridge_ready` | how long the loopback listener waits for its one connection | bridging computer (§3.9) |
| `BRIDGE_WRITE_STALL` | 30 s | how long one pending write in either direction may make no progress before the bridge closes | both (§3.9) |
| bridge buffering | one Noise record (at most 65 519 bytes) each way | memory per bridge; reads wait for the other side's writes | both (§3.9) |

`SHARE_ROWS_MAX` with `SHARE_ROW_RETENTION` sustains about 5.5 new ids a minute per phone and computer indefinitely, and much larger bursts. With bodies capped at `SHARE_RESULT_BODY_MAX` and kept `SHARE_BODY_RETENTION`, a hostile paired phone that fills the record costs at most about 64 MiB of bodies for that peer.

Post-auth resource protection is primarily per-peer and typed (`fed_busy`, `fed_body_too_large`, `fed_subscription_limit`, catalog Class-A violations); a receiver-local aggregate layer (cross-peer re-export budget, process-wide catalog-parse bound — §7.2 Class B) sits above it and refuses locally without attributing a peer protocol violation. Pre-auth protection is silent (I2).

## 11. Cross-version discipline

- **Outer** (framing, Noise pattern, prologue): a breaking change gets a new prologue string (`subc-fed/2`). Old and new cannot complete a handshake, so they fail closed and early.
- **Inner:** the encoding changes only by addition. Peers that don't know a new header field on an existing type ignore it. New types are gated by a `features` entry, so a peer never receives a type it didn't advertise support for; the rule that unknown types are ignored is the backstop, not the mechanism. A breaking body reshape gets a new type name, never an in-place change.
- **The one declared exception: catalog caps.** The §7.2 Class-A catalog validation is the only safety exception to additive evolution in v1. The encoding is unchanged, but a catalog that was legal in revisions r3 to r5 (Appendix A) and exceeds a Class-A cap is now filtered or rejected as §7.2 specifies: the operations cap drops a module, and the daemon-protection caps reject the snapshot. Interoperability with a sender from those revisions therefore depends on its catalogs satisfying the Class-A limits. Real catalogs are a few KiB, so this affects only a degenerate sender. It is a deliberate resource-safety incompatibility, not an accidental reshape.
- A QR pairing session (§3.6) is not an ordinary session: it negotiates nothing, carries only the computer's single result frame, and is strict about unknown fields. Pairing vocabulary evolves by QR version, not by `hello` feature.
- `share-v2` adds one closed-header member, `share_call.framed: true`, and replaces only the share session's call, byte and lifetime limits. Both hellos MUST list it; neither an ordinary `framed-calls-v1` negotiation nor a later restart gate enables it. A fallback v1 session retains its original wire and limits. The published share-v1 vectors are unchanged.
- Leaf bridges are a computer-only feature, `leaf-bridge-v1`, with one new `session_kind` value, one optional hello field (`bridge_id`) and three closed types. A peer that does not list the feature sees nothing new: it never receives a bridge hello or a bridge frame, and it would refuse an unknown `session_kind` with `fed_limits_unsupported`. Bridge vocabulary evolves by a new feature.
- The second key exchange (§3.11) has no feature string, because it takes place before either side could act on one. A side that doesn't know `link_kem` ignores it like any unknown hello field, and the session runs under the Noise keys. The order of the hellos works with every earlier version, because each of them sends its hello without waiting.
- The remote pairing control frames are gated on `remote-pair-v1`. The two D↔T purposes are separate Noise prologues, not hello session kinds. The optional local confirm-permission answer changes no §3.8 wire bytes.
- Introductions are a computer-only feature, `introduce-v1`, with five closed types and no change to an existing message or to §3.8. Between a peer without it and any other computer nothing happens, and a person pairs that computer by hand. New vocabulary for introductions needs a new feature.
- Share sessions are a feature, `share-v1`, with one optional hello field (`session_kind`) and three new types that are legal only on a share session. A peer that never sends `session_kind` sees nothing new. Like the subscription headers, the share headers are closed (§5.1), and on a share session even an unknown type is a violation, so share vocabulary evolves by a new feature. Error codes stay an open set: a phone keeps an unknown `fed_` code and treats it as unknown unless it carries `never_ran`.
- Subscriptions are a feature, `subscribe-v1`, with six new types and no change to any existing message; a peer that doesn't negotiate it sees nothing new. The six subscription headers are closed (§5.1), so subscription vocabulary evolves by a new feature, not by additive header fields. Their open values, the refusal `code` and the end `reason`, are the exception: a receiver keeps an unknown one rather than rejecting it.
- `mgmt-v1` and `effects-v1` were the first features added this way. They arrived as features with new fields and types, and changed no earlier message. A peer without them that receives a hello listing them sees two unknown feature strings and ignores them; a peer with them that receives a hello lacking them never emits their vocabulary. **Companion conformance vector:** a `call` with no `surface` field MUST be accepted by a serving side as `surface:"tool"`; a `call` with an unknown `surface` value MUST produce the typed `fed_bad_call` refusal, never a deserialization failure and never a session close.

## 12. Protocol violations (post-auth)

These are protocol violations from an **authenticated** peer:

- an oversize declared length, including a `catalog` body over its type-dependent cap (§5);
- a first frame other than `hello` (or the initiator's `bye` in its place, §6), or frames before negotiation completes;
- bytes behind a `hello` with `link_kem` in its Noise message (§3.11);
- a nonzero body on a bodyless type;
- a §5.0 strict-JSON or header-schema failure;
- a catalog exceeding a §7.2 rejecting Class-A cap (the module count or the per-module tool count, not the module-dropping operations cap);
- a breach of the frame-assembly budget or buffer cap (§9);
- a `call` with `framed: true` on a session that did not negotiate `framed-calls-v1`;
- any of the six subscription types (§5.1) on a session that did not negotiate `subscribe-v1`;
- a subscription frame received in the wrong direction (for a serving-only side, any `open`, `subscription_refused`, `notice` or `end`);
- a `subscribe` whose `id` is not greater than every earlier `subscribe` id on the session;
- a subscription header with a missing or extra member, or an `id`, `module`, `op`, `code` or `reason` outside its §5.1 rules;
- a non-empty body on `open`, `subscription_refused`, `unsubscribe`, or an `end` with a known reason other than `module_error`;
- an `end {module_error}` whose body is not the §5.1 error object.

A violation is handled loudly: a best-effort `bye {code:"fed_protocol_violation", message:<what>}`, then the session closes and the violation is logged (within the I4 limits). In-flight effects fail as on session loss (§9). Violations are never silently tolerated: an authenticated peer sending garbage is a bug or a compromise, and both must surface.

**While the hellos cross,** what a side can still say depends on which key the other one reads with (§3.11):

| what | what happens |
|---|---|
| the initiator can't read the responder's hello, its offer is malformed, or the initiator has no random numbers | the initiator sends a `bye` instead of its hello, under the old key: `fed_protocol_violation`, `fed_limits_unsupported` or `fed_internal` (§6) |
| the initiator refuses something else in the responder's hello | the initiator sends its hello, with the answer, and then its `bye` under the new key |
| the responder refuses something in a hello whose answer is well-formed | a `bye` under the new key |
| the responder can't read the initiator's first frame, its answer is malformed, or it answers an offer that wasn't made | the responder closes without a `bye`, and logs why |
| the time limit, a lost connection, a half-written hello | closes without a `bye` |
| a wrong ciphertext of the right length | ML-KEM doesn't notice: it returns another secret, on purpose. The next Noise message doesn't decrypt, and the session ends |

A `bye` stays best-effort here as well: TCP can lose it when the other side has sent something in the meantime.

During a rotation drain, the peer cannot know the drain started until the bye is sent, so otherwise valid traffic before the bye is legal. A new `call` receives a zero-dispatch `fed_busy`, while `catalog`, `effect_status`, `effect_status_result`, `call_frame`, `call_cancel` and `keepalive` are processed normally. A new `subscribe` receives `subscription_refused {code:"fed_target_unavailable"}`, while `unsubscribe` is processed normally (§3.5). Traffic arriving after the rotation bye is unread, and is not classified as a violation.

A duplicate `effect` on a non-ledgered call, using §8.2's ring path, is the one deliberate exception. It gets the typed per-call refusal `fed_duplicate_effect` rather than a session close, because the session's other in-flight effects are innocent. A ledgered duplicate follows §8.8 steps 1–3 (recorded replay, fence or expiry) and MUST NOT receive `fed_duplicate_effect`.

A subscription is never answered `subscription_refused` for a violation. `subscription_refused` is for a well-formed `subscribe` that §8.9 admission turns down; a malformed or out-of-order subscription frame closes the session like any other violation. Two subscription cases look similar but are not violations: an `unsubscribe` for an unknown, refused or ended id (ignored, §8.9), and an unknown refusal `code` or end `reason` (kept as a string).

On share sessions (§3.7), these are also violations: `share_ready`, `share_call` or `share_result` on any session that is not a share session; a hello with `session_kind: "share"` from the Noise responder; on a share session, any type other than the three share types, `keepalive` and `bye`, including an unknown type; a share frame in the wrong direction; any frame from the phone other than `keepalive` or `bye` before `share_ready`; a `share_call` while another is unanswered, or past `SHARE_CALLS_MAX`; a share header with a missing or extra member, a non-canonical `share_id`, a `module` outside its §5.1 rule, or an unknown `k`; `never_ran` that is not `true`, or on a `k` other than `error`, or on a code that cannot carry it (`fed_bad_call`, `fed_dispatch_ambiguous`, `fed_share_id_conflict`, `fed_share_expired_id`, `fed_share_outcome_withheld`, or a code without the `fed_` prefix); a body on `share_ready` or an `in_progress` result; an `error` body that is not the §8.5 error object; and a `share_call` or `share_result` declaring a body over its type-dependent cap. A share hello with `connection_attempt_id`, or a hello with an unknown `session_kind`, is not a §12 violation: it gets `fed_limits_unsupported` (§6).

For leaf bridges (§3.9), these are also violations: a hello with `session_kind: "leaf_bridge"` from the Noise responder; `bridge_ready` on any session that is not a leaf bridge; `bridge_request` or `bridge_refused` on a session that is not an ordinary session that negotiated `leaf-bridge-v1`; a bridge header with a missing or extra member, a `bridge_id` other than 32 lowercase hex characters, or a `bridge_refused` `code` other than `fed_bridge_unavailable` or `fed_busy`; a body on any bridge type; on a leaf bridge before the switch, any frame from the hub computer other than `bridge_ready` or `bye`, any frame from the bridging computer other than `bye` (a `keepalive` included), and any bytes behind `bridge_ready` in its Noise record. After the switch a bridge carries no frames, so nothing on it is read as one. A bridge hello with `connection_attempt_id` or a malformed or misplaced `bridge_id` is not a §12 violation: it gets `fed_limits_unsupported` (§6).

Under `share-v2`, a `share_call` past `SHARE_V2_CALLS_MAX` or `SHARE_V2_BYTES_MAX` is a violation, checked with the one-outstanding rule at its declared body length. `framed: false`, a non-boolean `framed`, or any `framed` on a v1 share session is a header-schema violation. Framing/head failures inside an admitted-size body are `fed_bad_call`, not violations. Exhausting the per-peer share byte reservation is backpressure, not a violation.

`pair_commit`, `pair_nonce`, `pair_reveal` and `pair_confirm` on an ordinary or share session are protocol violations, whatever was negotiated (§3.8). `pair_confirm` is only for computer pairing. The first three are also used on a remote ceremony with a different closed schema (§3.10). A computer pairing session has no ordinary close codes: §3.8's strictness ends the attempt with `bye {code:"fed_pairing_failed"}` instead.

The five introduction types (§3.12) are protocol violations outside an ordinary session between two current verified computers that negotiated `introduce-v1`. A missing or extra member, a `reason` that its `state` doesn't have, an id, key or fingerprint that isn't lowercase hex of its exact length, a `computer_links` list that isn't sorted, has a repeat or is too long, or a body is a violation even there.

The seven §3.10 C↔T control types are protocol violations outside a feature-negotiated ordinary computer session, and their wrong direction, excess or missing members, invalid fields, or bodies are violations even there. A §3.10 D↔T-only type on any other session (including a status request on a ceremony) is a violation. On the standalone D↔T purposes, their closed vocabulary, order, direction and member rules apply, including the first-frame window binding on a ceremony and the one request/one answer limit on status. A ceremony violation ends the attempt without a grant; a status violation closes without a pin. Neither purpose uses ordinary-session close codes. The optional phone attestation handling is the exception described in §3.10.

## 13. Profile (the configuration this protocol reads)

Profiles are plain JSON files, parsed under the §5.0 strict-JSON rules. `ck callosum` is a convenience and validation layer, not a second config format; hand-authored files remain valid if they satisfy this section. The parser, `crates/fed-core/src/profile.rs`, is the authoritative schema. Unknown top-level and per-peer fields are ignored, so a newer profile still loads; unknown keys inside `remote_pairing` are a load error. Some settings that earlier profiles carried now live elsewhere: the per-peer link limits come from Connected Devices' settings (below), and `device_key_path` and the rendezvous `account` and `device_token_path` fields are no longer profile fields; the parser ignores them like any unknown field.

Top-level fields:

| field | type | default | constraint / meaning |
|---|---|---|---|
| `listen_addr` | string | absent | omit on a dial-only node |
| `mdns_advertise` | bool | `true` | whether this device advertises itself over mDNS on the local network |
| `wan_port_mapping` | bool | `true` | whether this device requests a WAN port mapping |
| `rendezvous` | object | absent | rendezvous service settings (below); omit to run without an account |
| `audit_retention_ms` | integer | `2592000000` (30 d) | minimum `3600000` (1 h); age window for local serving-audit rows — older rows are pruned in bounded batches behind a chain checkpoint that keeps the retained audit log tamper-verifiable |
| `audit_max_rows` | integer | `500000` | range `[1000, 2^63−1]`; local serving-audit row target — a storage-safety backstop allowed to prune rows still inside the age window under pressure |
| `expose_profiles` | object | `{}` | map from exposure-profile name to an exposure profile (below); names follow the §7.1 identifier rules |
| `remote_pairing` | object | absent | `{"profiles": {"phone"?: <name>, "app"?: <name>}}`: the exposure profile a phone or desktop app paired by remote pairing (§3.10) starts with. Each name MUST exist in `expose_profiles`; an `app` profile is also subject to the consumed-service rule below. Unknown keys and an explicit `null` are load errors |
| `peers` | array<peer> | `[]` | zero or more pinned peers |

The `rendezvous` object (rdv-wire) has these fields: `control_url` (non-empty; scheme `wss`, or `ws` only for localhost or a literal loopback address; no userinfo, query or fragment; no path, or exactly `/v1/ws`); `relay_base_url` (non-empty; scheme `wss`, or `ws` only with `allow_insecure_relay`; no userinfo, query or fragment); and `allow_insecure_relay` and `allow_insecure_enrollment` (bool, default `false`).

An exposure profile is an object with:
- `expose` (required array): each entry is `{module, tool}` or `{module, operation}`, with exactly one axis per entry. Duplicate `(module, axis, name)` entries are invalid, and both fields are validated against the §7.1 identifier rules. An empty list exposes nothing.
- `share_operations` (optional array of `{module, operation}` objects, default empty): the operations a peer using this profile may call on a share session (§8.10).

Several peers can name the same exposure profile, and an edit to it applies to all of them.

Per-peer fields:

| field | type | default | constraint / meaning |
|---|---|---|---|
| `name` | string | required | display only; never identity |
| `public_key_hex` | string | required | 64 hex chars, decodes to 32 bytes, MUST identify a non-small-order X25519 public key (checked at load; the Noise library performs no such check) |
| `address` | string | absent | omit if that peer dials us |
| `expose_profile` | string | absent | names an entry of `expose_profiles`, which supplies this peer's exposure and share operations; absent means deny-all. An unknown name, `null` or a non-string is a load error |
| `bind_identity` | object | required | `session` is a required non-empty string; legacy `project_root` is accepted but ignored, and new pairing entries omit it; `harness` is forbidden in the profile and callosum-stamped from the live roster class (§8.4) |

**Per-peer link limits.** The limits a peer's sessions run under are not profile fields. Connected Devices takes them from its own settings, one value for every peer, and a profile field of the same name is ignored like any unknown field:

| limit | settings key (`devices` group) | meaning |
|---|---|---|
| `max_in_flight` | `calls_at_once` | serving execution permits announced in hello (§6, §8.7) |
| `max_subscriptions` | `live_watches` | this side's cap on the peer's live §8.9 subscriptions across its sessions, pending ones included. Sent in every hello that lists `subscribe-v1` (§6); it also sets the open-rate burst, max(30, value), and bounds each watch route's cap |
| `max_body_bytes` | `max_message_mb` (in MiB) | the largest fed-frame body this side accepts, announced in hello (§6) |
| `default_deadline_ms` | `call_time_limit_minutes` (in minutes) | minted onto every outbound call (§8.1); also the origin's monotonic parking budget (§3.5) |
| `reconnect_grace_ms` | `reconnect_grace_seconds` (in seconds) | successor grace measured from entering dormancy, not renewed by failed reconnect attempts (§3.5) |
| `ledger_retention_grace_ms` | `change_records_keep_hours` (in hours) | retention grace after a peer-confirmed watermark (§8.8) |
| `max_ledger_rows_per_peer` | `change_records_max` | ledger row budget per peer (§8.8) |
| `max_ledger_bytes_per_peer` | `change_records_max_mb` (in MiB) | ledger byte budget per peer (§8.8) |

One more setting of the same group applies to every connection rather than to a limit: `quantum_safe_link` (default `true`). Off, this computer offers no second key exchange when it accepts and ignores an offer when it dials (§3.11), so the other side sees a version that doesn't have it. It takes effect with the next connection.

`keepalive_interval_ms` is fixed at `15000`, and `ledger_dispatch_max_ms` is `min(default_deadline_ms × 2, 7200000)`. The settings layer validates each value; the values a hello announces still have to fall within §6's valid ranges.

A peer carrying an inline `expose` list or a `verified` field fails to load, whatever the value, `null` included. Exposure comes only from `expose_profile`, and trust lives in the roster, where the pairing ceremony sets it.

Validation and semantics:

- **Explicit `null` is a load error for every optional numeric field** (the
  two audit settings, `audit_retention_ms` and `audit_max_rows`). Omit a field to get its default; `null` is refused
  rather than read as "default", so a templated or half-deleted value cannot
  quietly run as a setting nobody chose.
- **Profile load validation (fail-loud at startup):** a peer `public_key_hex` MUST decode to 32 bytes; the profile is rejected if any peer key equals this device's own public key (self-peering), duplicates another peer's key, or collides with another peer's **fingerprint**; X25519 low-order/small-subgroup points are rejected. `snow` performs no all-zero or small-order check of its own (it completes a handshake whose Diffie-Hellman results are all zero), so rejecting them is the implementation's own job and is required, not optional: at profile load, and again for a remote static as it is received (callosum checks in the IK pin check and in both pairing trials).
- **Consumed services by device class:** an exposure profile that lists a consumed-service module (in `expose` or `share_operations`) may be assigned to a rostered `computer`. Assigning one to a rostered `app` is a load error: apps use the built-in vault list instead. For any other class, the only consumed-service entries allowed are the eleven vault approver operations of §8.3; any other consumed-service entry is a load error. The live class gates still apply.
- Deny-all default: a peer with no `expose_profile` can connect, exchange catalogs (receiving an **empty** snapshot from us), and call nothing. `expose` entries are structured objects, not delimited strings, so there is no split-character ambiguity.
- **Trust gate (both directions):** a peer the roster does not hold as verified can still establish a Noise session and send keepalives. Its exposure set behaves as empty in both directions: (1) the serving side advertises no tools or management operations to that peer and refuses every forwarded call at the exposure boundary, and (2) the receiving side builds no `fed:<fp>:*` loopback providers from that peer's advertised snapshot.
- The device private key is held in the vault module and never leaves this computer or reaches a log (I4). Connected Devices creates it on a fresh install and refuses to start rather than replace a recorded identity.
- Profile reload semantics (hot vs restart) are implementation-specific, not wire; on any exposure or verification change the serving side MUST enforce the new profile on the next catalog snapshot and the next call taken under that profile (§8.3's per-call check makes stale-catalog exploitation structurally impossible).
  Callosum applies exposure-only edits without reconnecting: existing sessions and unrelated subscriptions remain open, the next catalog and call use current effective exposure, and withdrawn watches end `not_exposed`. Until a call passes the final authorization check that marks it running, the permission for its operation must stay the one it was captured with. That permission is the list, organization grant, sharing switch or module declaration that allows the operation, the device's own choice for it, whether it reads or changes, and, for a declared operation, the module process that declared it. If any of these changed in between, the call is refused, even if the same permission was given back before the check. A change to other operations does not refuse it, so a restart of one module leaves waiting calls to another module alone. Work already past the check may finish.

  Nothing was sent for a call refused at this check. If the session goes on, the code proves it: `fed_not_exposed` when the peer may not make the call now, and `fed_not_ready` when it may, but the permission changed in between or the module is not available yet. If the session is ending, because it was replaced or is closing, or because the peer was removed or suspended or this computer's own membership ended, the code is `fed_session_closed`. It does not claim that the call never ran, because the same effect may already have been resent on a new session; the origin asks for the outcome there (§8.8). Trust and membership changes can still invalidate an established transport, even after membership is restored. A call refused because of such a change while its session is still open gets `fed_admission_fenced`.
- **Peer removal / key change is immediate revocation:** when a reload removes a peer or changes its pinned key, callosum MUST immediately close all sessions for the old key (no `bye` owed — the peer is no longer trusted), tear down every `fed:<fp>:*` loopback provider connection (consumers get GOODBYE), cancel serving-side in-flight effects from that peer, and forget its catalog/generation state. The old key never completes another handshake.

### 13.1 Retired manual verification codes

`fed-verify-v1` and `fed-verify-v2` were used by the retired manual pairing
ceremony. They are not supported. The historical vectors remain in
`test-vectors/fed-wire/verification-code.jsonl`. Phones pair by §3.6 and
computers by §3.8.

## 14. Conformance checklist (core)

1. **Exposed call succeeds:** a local caller on one computer calls a `fed:<fp>:stub` tool served by a remote computer over a real WAN path; the result returns; the serving side records an `allowed` audit row with the terminal outcome.
2. **Refusal at the boundary:** call to a non-exposed tool on the same module returns `fed_not_exposed`; assert **zero loopback frames** toward the serving subc for that call; audit row with the refusal code.
3. **Invisible ≠ refused only:** the non-exposed tool never appears in the origin's re-exported catalog.
4. **Keepalive-loss partition:** severing the WAN link (or SIGSTOP on one callosum process) drives the peer's reaper within the staleness window plus the §9 adjudication grace; local consumers of `fed:*` tools observe route-GOODBYE (connection-granular); a non-ledgered in-flight call's local consumer arm settles outcome-unknown class. (A ledgered in-flight effect's local-consumer arm fails `fed_partition` while its durable row stays unsettled for §8.8 reconciliation — see §14c vector 3; the partition never durably settles a ledgered row.)
5. **Deterministic dialer + simultaneous-dial:** both-addresses config converges on the one session §2.1's simultaneous-dial rule keeps (lower attempt id, else lower-pubkey initiator, else incumbent); no connection thrash over 60 s.
6. **Caps enforced both directions:** a body over the peer cap fails locally without transmission; an on-wire oversize declaration closes the session as a violation.
7. **Catalog freshness:** remote module restart with a changed provides list propagates through a snapshot and a subc `catalog.update`; in-flight calls on other modules of that peer are undisturbed.
8. **Cross-version tolerance:** a hello with unknown fields, an unknown feature string, and an unknown frame type is ignored without error; version mismatch closes typed.
9. **Effect-id discipline:** a crash-restart of the origin uses a fresh effect incarnation and resumes `seq` from the next reserved block; a restored backup may reuse numbers but not effect ids. Catalog `generation` also survives restart (persisted) — a restarted peer's first snapshot is not discarded as stale.
10. **No plaintext leakage:** packet capture of a full session shows nothing but outer record lengths + Noise ciphertext; no tool names, module ids, or key material on the wire outside the tunnel.
11. **Duplicate effect refused:** a replayed non-ledgered `call` header (same incarnation+seq, in-flight and settled-ring variants) gets `fed_duplicate_effect` with zero loopback frames. A replay of a ledgered effect is not this vector: per §8.8 it MUST NOT be answered `fed_duplicate_effect`, and resolves through recorded replay (the recorded terminal verbatim, zero dispatch), fence, or expiry, which §14b 6 checks.
12. **Revocation teardown:** removing a peer from the profile mid-session closes its sessions and GOODBYEs its `fed:*` re-exports. A redial from a never-paired or tombstoned key gets zero bytes. A remembered unpaired device of any class that dials directly gets message 2 followed by an authenticated `fed_tombstoned` goodbye before hello, including after the responder restarts. Re-pairing restores ordinary admission and discards the remembered unpairing; pairing windows still work. The goodbye counts against the normal listener limits and cannot hold a half-open slot past the handshake deadline.
13. **Sanitized pre-dispatch errors:** with the serving module stopped, a call returns `fed_target_unavailable` and the wire carries no local path/config detail; fuzz: duplicate JSON keys, non-finite numbers, and 200-deep nesting in headers/catalog/call bodies are rejected per §5.0.

## 14b. Conformance checklist (management surfaces and effect ledger)

Vectors 4–9 require deterministic fault-injection hooks in the implementation (test-only crash points: after origin intent fsync / before first write; after serving admitted fsync / before dispatch; after dispatch side effect / before outcome fsync; after outcome fsync / before terminal send) plus a controllable retention clock and scripted module modes (side-effect-then-block, terminal-after-cancel, never-terminal).

1. **Surface discrimination:** a management call (`surface:"management"`, body `{method,params}`) routes to the ManagementSurface and is exposure-checked on the `operation` axis; a tool call never matches an operation exposure and vice versa (cross-axis confusion test: same string exposed as a tool name must not admit a management method of the same name).
2. **Original call shape:** a call with no `surface` and no `mutating` executes as a tool call on a serving side over a non-effects-v1 session; unknown `surface` value → `fed_bad_call`, session survives; a call missing `mutating` on an effects-v1 session is a protocol violation.
3. **Feature gating:** management snapshots/calls never sent without `mgmt-v1`; mutating calls (including `kind:"mutate"` management ops) never sent without `effects-v1` (typed `fed_effects_unsupported` locally, zero wire traffic); a hello omitting `effects-v1` while ledgered effects are live → `fed_feature_downgrade` refusal.
4. **Ledger WAL ordering, origin:** crash-cut between intent fsync and network send reconciles to `not_sent` with zero serving dispatch (serving epoch unchanged).
5. **Ledger WAL ordering, serving:** crash-cut after outcome fsync/before terminal send → reconciliation finds `recorded`, side-effect count 1, retry dedups. Crash-cut after dispatch side effect/before outcome fsync → no terminal emitted; the orphaned `admitted` row forces `not_found` + `ledger_complete:false` → reconciliation records `ambiguous` (assertions fail on a clean miss). Crash-cut after admitted fsync/before dispatch → same ambiguous answer (honest pessimism; the two cuts are indistinguishable by design).
6. **Fence/dedup/expired ordering:** exact recorded re-send → recorded terminal verbatim, zero dispatch; seq at-or-below the expired floor → `fed_outcome_expired`, zero dispatch; lower unseen seq above the floor → `fed_seq_fenced`, zero dispatch; new incarnation resets the fence space without touching old-incarnation dedup; retention pruning advances the floor so an expired exact replay answers `fed_outcome_expired`, never `fed_seq_fenced`; on the origin, `fed_seq_fenced` and `fed_outcome_expired` each settle the row `ambiguous` (§8.8 disposition — neither proves non-execution), never `not_sent`.
7. **Watermark semantics:** the destination-scoped settlement watermark prunes rows (+ grace) including orphan-set entries; watermark from a different incarnation or regressed value is ignored; a peer's watermark never prunes another origin's rows.
8. **Mutating lane:** several unsettled mutating calls on one session hit the network in seq order, settle in any order, and a status question behind them is answered after all of them are decided; none is written on another session while one of them is unsettled. During a drain-then-redial rotation with no overlapping primary, concurrent mutating admissions at the origin hit the network in seq order: post-trigger calls park and are not written on the successor until earlier mutating effects have terminally settled or entered recovery. Concurrent pure calls are exempt from lane ordering, park for the successor during the drain, and never move fence/watermark state; a ledgered effect id re-sent as `mutating:false` is still dedup-blocked: it is answered as §8.8 step 1 answers an exact recorded hit (the recorded terminal, byte-verbatim, zero dispatch), never `fed_duplicate_effect` and never a fresh execution. Parked-call capacity, wait-budget and dormancy-grace refusals follow §3.5: local `fed_busy` or `fed_partition`, without an effect suffix, send-log row or transmitted call bytes.
9. **Ledgered deadline honesty:** origin deadline fires → consumer gets ambiguous `fed_deadline` with effect id, no recorded terminal exists yet; module finishes within `ledger_dispatch_max_ms` → outcome persisted, `effect_status` serves the truth; module exceeds the bound → orphan-set entry, `ledger_complete:false`, serving state released (asserted: no route/corr leak).
10. **Role fidelity:** a management-only module re-exports with only a ManagementSurface role; a mixed module whose operations are all unexposed re-exports as ToolProvider only.
11. **Ledger quota:** a peer over its ledger quota with nothing confirmed gets `fed_ledger_full` pre-dispatch; the origin durably settles the row `not_sent` (§8.8 disposition); watermark advancement frees quota; a peer whose negotiated body cap times its in-flight admissions reaches the byte quota is refused before dispatch even while stored bytes are far below the quota (prospective accounting, §8.8).
12. **effect_status limits:** concurrent duplicate queries each get their own lookup and frame; over-rate queries answer `status:"busy"`; a recorded body over the current negotiated cap answers `body_omitted:true` with the outcome kind intact.

## 14c. Conformance checklist (exactly-once hardening)

1. **Epoch honesty:** a serving store recreated between sessions answers under a new `ledger_epoch`; the origin classifies every pre-recreation unsettled row `ambiguous`, never `not_sent` — including a `not_found` + `ledger_complete:true` answer from the fresh store.
2. **Epoch-before-busy:** an `effect_status_result` carrying a mismatched epoch classifies immediately (ambiguous arm) even when `status:"busy"`; retry policy applies only to same-epoch busy answers.
3. **Non-settling advisories:** receipt of `fed_deadline` / `fed_cancelled` / `fed_shutdown` / `fed_dispatch_ambiguous` for a ledgered effect leaves the origin row unsettled and the watermark unmoved; the mutating gate toward that peer closes until reconciliation settles the row with truth.
4. **Ambiguous dispatch:** a lost loopback response or dispatch-task death on the serving side leaves the ledger row `admitted` and emits `fed_dispatch_ambiguous`; no fabricated `fed_internal` outcome is recorded or replayed.
5. **Omitted-body replay:** a `call_frame` replay with `body_omitted:true` does not settle the origin row; reconciliation leaves the row unsettled and opens the session, and a later session with a sufficient cap fetches the recorded body.
6. **Pure-call floor:** a seq at-or-below the expired floor arriving as `mutating:false` is refused (`fed_outcome_expired` class), never re-dispatched.
7. **Regression tripwire:** rolling the serving store back to an earlier same-epoch snapshot and reconnecting trips the origin's sentinel check — the (peer, epoch) is durably poisoned, the poison survives an origin restart, misses classify ambiguous, and health surfaces the poisoned state; a fresh-epoch peer is unaffected.
8. **First-connect barrier:** an origin restarting with durable unsettled rows runs reconciliation synchronously on its first connect — no new mutating call reaches the wire before outstanding rows settle.
9. **Recovery owns settlement:** a retained outbound waiter receives the reconciliation verdict (recorded/not_sent/ambiguous) directly; it never times out into a spurious outcome-unknown after recovery settled its row.
10. **Reclassification:** a catalog refresh flipping a tool or management operation pure↔mutating forces provider re-registration (fresh modes); the next call classifies under the new mode — including a mixed module whose only change is a management-operation kind.
11. **Tombstone fail-closed:** a tombstone whose durable append fails still refuses the peer (before, during, and after peer-runtime creation); the append retries to durability; startup replays credential tombstones before the WAN listener binds.
12. **Dedup at capacity (§8.7):** with the execution budget exhausted, a retry of an already-recorded effect is answered its recorded terminal (dedup replay), never `fed_busy` — zero-dispatch answers acquire no permit.
13. **Cross-session execution accounting (§8.7):** fill the budget with short-deadline ledgered calls, rotate by drain-then-redial or reconnect; the successor is answered `fed_busy` until the old dispatches reach terminal or bound — permits follow the dispatch, not the session.
14. **Permit release at bound (§8.7):** a ledgered dispatch reaching `ledger_dispatch_max` releases its permit (orphan-set entry, best-effort CANCEL); a subsequent call acquires it. A post-advisory module terminal is persisted and releases the permit without a second wire frame.
15. **`fed_busy` settles not_sent (§8.7):** a mutating call refused `fed_busy` durably settles the origin send-log row `not_sent` before the consumer sees the refusal; the mutating lane does not stay blocked awaiting reconciliation.
16. **Catalog caps (§7.2):** 64 surviving modules / 256 surviving tools / 256 surviving ops pass. N+1 modules or tools is whole-snapshot-rejected with prior provider state untouched before the close, protecting local daemon registrations. N+1 operations drops only the offending module, logs one WARN, and applies the remaining snapshot. Non-object modules, invalid ids, repeated ids (all copies), and repeated tool or operation names likewise drop only the affected modules. Survivor counting: a snapshot over the raw count but under the cap after drop-filtering passes; only modules retaining a usable surface count toward 64.
17. **Catalog body cap (§5/§7.2):** a `catalog` frame declaring body_len = 1 MiB + 1 (or over a smaller negotiated cap) is rejected at assembly before body buffering; a 2 MiB catalog under a 16 MiB negotiated cap is a §12 violation.
18. **Sender suppression (§7.2):** a sender whose exposure exceeds a Class-A cap emits a fresh-generation empty snapshot (withdrawing exposure) plus a local health reason — never the over-cap snapshot, never silence that leaves a stale snapshot live.
19. **Pre-commit permit bound (§8.7):** an admitted-row fsync that never returns does not hold the execution permit forever — the receipt-anchored `deadline_ms` (or a cancel/session-loss) releases it exactly once and permanently suppresses dispatch; a write later proven committed never revives dispatch and is recorded `not_dispatched` (§8.8, release before promotion), staying an admitted orphan only if that record fails.
20. **Budget resize across rotation (§8.7):** drain the old session, send its rotation bye, then establish the successor with no overlapping primary. A successor hello advertising a smaller `max_in_flight` grandfathers old dispatch permits (never revoked) and blocks new acquisition until usage falls below the new capacity; a larger value applies only to future acquisitions; capacities are never summed.
21. **Multi-peer catalog parse bound (§7.2):** N configured peers each sending a 1 MiB catalog at once do not stack N × 1 MiB of concurrent DOM parses — the process-wide catalog-parse bound transport-backpressures the excess; no peer is charged a protocol violation for it.

## 14d. Conformance checklist (QR pairing, §3.6)

The `fed-pairing-v1` vectors drive these, through each implementation's real responder or initiator path.
The [`fed-pairing-relay-v1`](../test-vectors/fed-pairing-relay-v1/) vectors record complete relay pairing exchanges, including direct fallback, attestation, and refusal.

1. **Bytes:** the QR codec and every refusal, the PSK, the three-output HKDF, messages 1 and 2 with fixed keys and ephemerals, the handshake hash, and the four confirmation words, all byte-identical to the vectors.
2. **Zero bytes on every refusal:** a wrong secret, an expired or used window, no window, a plain IK message 1 from an unpinned key, and a replayed message 1 each get no response byte.
3. **Foreign key:** the right secret from a key not on the account's device list gets zero bytes, shows no prompt and leaves the window open; a legitimate dial afterwards succeeds.
4. **Equal work:** with a window open and a wrong secret, and with no window, the responder runs the same DH, HKDF and AEAD sequence. This is counted, never timed.
5. **Atomic claim:** of two initiators proving the same secret, exactly one gets message 2.
6. **Quarantine:** a stray frame from the phone while pending is dropped, dispatches nothing and doesn't extend the 120 s deadline; the session can still end granted.
7. **Result frames:** `pairing_result` granted is sent only after the roster write; `bye {code:"fed_pairing_declined"}` follows a decline or mismatched words, and `bye {code:"fed_pairing_expired"}` follows the 120 s limit or a replacing window, each with no body; strict parsing of `pairing_result`; `pairing_result` on an ordinary session is a protocol violation.
8. **The phone's own checks:** a code whose key isn't a live `fed-serve` device in the account's list is never dialed; `granted` followed by a no, or by no answer, saves nothing; a computer that is already paired gets no question, and nothing is saved.
9. **Over the relay:** without an open window the computer refuses an unpaired device's grant without taking the pipe, and with one it refuses the grant of a device that isn't on the account's device list; a newer pipe of a device ends its older one that still waits for message 1; the right secret under a key other than the grant's device gets zero bytes and leaves the window open; a wrong secret counts against the grant's device, the global limiter and the window; a paired phone's ordinary sessions work while an attest-only window names it, and that window changes nothing but the proof; with a §3.10 window for the same phone open, message 1 decides between the two.
10. **One handshake at a time:** a phone whose direct and relay connections are ready together sends one message 1 and uses the code once.
11. **Pairing again:** a phone, a simulator or a desktop app that the computer has paired already is granted again, directly and over the relay, with the class and group of the new window; the result equals an unpair followed by a pairing, and its open session ends. A device paired as a computer is declined, and nothing changes.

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

## 14f. Conformance checklist (second key exchange, §3.11)

1. **Bytes:** from the recorded private keys and hellos, `h`, `ss`, PRK, `t`, `K_DA`, `K_AD` and every Noise message equal the `link-kem-v1` vectors, on both sides; the hellos are also accepted cut into several Noise messages.
2. **The member:** each side accepts and refuses exactly the shapes that the vectors list for its peer's role.
3. **Every way to connect:** two current implementations run the exchange on a direct session, over a relay pipe, on a share session and on a leaf bridge in both dial directions.
4. **Old and new:** with either side old, the session comes up under the Noise keys, also over a stream that holds only a few bytes. An old initiator's frames behind its hello are kept although the responder had offered.
5. **The order:** the initiator writes nothing before it has read the whole hello, however slowly that arrives. The responder writes its hello without having read anything.
6. **The change:** a message that arrives right behind the initiator's hello is opened with the new key, also by a reader that buffers ahead. Nonces go on.
7. **Failures:** each line of §12's table. No failure leads to a session without the exchange when it was offered, and no error text shows a value of `link_kem`.
8. **A recording:** with all keys of the Noise session, the two hellos can be opened and nothing after them.
9. **Switched off:** no offer when accepting and no answer when dialing.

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

## Appendix A. Revision history

Numbered revisions are listed in order. Later amendments were named by the hello feature they added and follow the numbered list.

| Revision | Change |
|---|---|
| r3 | The base protocol: Noise IK sessions (§3), fed-frames (§5), `hello` (§6), catalog exchange (§7), tool-call forwarding (§8.1 to §8.7) and keepalive (§9). |
| r4 | Added management surfaces and the at-most-once effect ledger under the `mgmt-v1` and `effects-v1` features (§6), with the catalog `management` entry (§7.1), the call fields `surface`, `mutating` and `confirmed_watermark` (§8.1), `effect_status` (§8.8), new error codes and the bye code `fed_feature_downgrade` (§8.5), without changing any r3 message. |
| r4.1 | Added the manual verification code (§13.1). |
| r5 | Added the WebSocket outer carrier (§2.0.1) and the optional hello field `connection_attempt_id` (§2.1, §6). |
| r6 | Hardened exactly-once behaviour: `max_in_flight` became a bound on serving execution that includes ledgered dispatch after an advisory (§8.7), catalogs gained cardinality caps and a body cap (§5, §7.2), and ledgered dispatches survive session loss (§9); the catalog caps are the one declared exception to additive evolution (§11). |
| r6.1 | Made ledger byte-quota accounting prospective (§8.8). |
| r6.2 | Added bounded audit retention (§8.4, §13) and made a peer with exposure but no `verified` field a profile load error; current profiles reject the `verified` field outright (§13). |
| r6.3 | Reserved the `fed_` code prefix for the federation layer, so a module error using it is rewrapped as `executor_error` (§8.5). |
| r6.4 | Added QR pairing sessions (§3.6) and the host-refusal hint on `fed_target_unavailable` (§8.5), leaving ordinary sessions unchanged. |
| r6.5 | Made receivers ignore unknown hello fields and added the optional hello fields `machine_id`, `key_record` and `key_record_seen` (§6). |
| r6.6 | Replaced the r6.5 `key_record` and `key_record_seen` shapes with per-key versions (§6); no implementation ever sent the r6.5 shapes. |
| r6.7 | Added subscriptions under `subscribe-v1` (§8.9): six frame types (§5.1), the `max_subscriptions` hello field and profile setting (§6, §13), the catalog `delivery` field (§7.1) and subscription handling in the rotation drain (§3.5). |
| r6.8 | Added share sessions under `share-v1` (§3.7, §8.10): the hello `session_kind` field (§6), three frame types (§5.1), share limits (§10) and new bye and error codes (§8.5), leaving ordinary sessions unchanged. |
| r6.9 | Added framed management calls under `framed-calls-v1` (§8.1, §8.3) with the catalog `payload` declaration and the refusals `fed_payload_not_accepted` and `fed_payload_too_large`, the catalog `confirm` mark (§7.1), the optional QR pairing attestation (§3.6) and the session assertion (§3.6.1). |
| r6.10 | Added computer pairing sessions (§3.8) under the prologue `subc-fed/1 computer-pair`, with four frame types (§5.1), the bye code `fed_pairing_failed` and the `computer-pairing-v1` vectors; the new types are protocol violations on other sessions (§12). |
| r6.11 | Recorded proven non-dispatch of ledgered calls as `not_dispatched`, sending `fed_target_unavailable` only once the proof is durable and answering status with a complete `not_found` (§8.5, §8.8), with no new wire vocabulary or hello feature. |
| r6.12 | Added the optional computer-only `hub` hello field (§6). |
| r6.13 | Added leaf bridges under `leaf-bridge-v1` (§3.9): the `leaf_bridge` session kind and `bridge_id` hello field (§6), three frame types (§5.1), the bye code `fed_bridge_unavailable`, bridge limits (§10) and violations (§12). |
| r6.14 | Added remote pairing (§3.10): the `remote-pair-v1` control frames, the ceremony and status Noise purposes, closed headers (§5.1), refusal codes (§8.5), limits (§10) and violations (§12), leaving the §3.8 wire unchanged. |
| r6.15 | Scaled the fed-frame assembly budget with the frame's declared length, to `max(60 s, L / 32 KiB/s)` (§9, §10). A fixed 60 s ended any 16 MiB frame on a link slower than about 2.2 Mbit/s as a protocol violation while it was still arriving. Frames up to 1.875 MiB keep the 60 s budget. |
| r6.16 | Stated that a winning `hub` choice naming the same hub keeps the stored pin; only a choice of a different hub clears it (§6). No new wire vocabulary. |
| r6.17 | Required a fresh effect incarnation and ledger epoch each time a store starts serving (§8.8). No change to wire messages or pairing identity. |
| r6.18 | Let the serving side hold an effect status answer for up to 3 seconds while the asked change is still running (§8.8), so an origin must wait clearly longer than that for an answer. No new wire vocabulary. |
| r6.19 | Let either key order use a direct dial from the hub on `bridge_request` (§3.9). After a failed direct dial, the ordinary session's carrier orders the reverse request and any relay the bridging computer may open. No new wire vocabulary. |
| r6.20 | Added the optional top-level `hub_detached` marker for ordinary computer hellos (§6). A detached computer omits `hub`, so a receiver without the marker rule sees no choice to adopt. |
| r6.21 | Added the optional top-level `lets_you_add` announcement for paired computers (§6). It is only for display and does not change pairing or introduction admission. |
| `effects-v2` | Added list status queries and confirmed ranges to the effect ledger (§5.1, §8.8). |
| `share-v2` | Added share framing and the v2 share-session budgets (§3.7, §8.10, §10, §14e), leaving the share-v1 wire and vectors unchanged. |
| `on-behalf-v1` | Added agent claims on calls (§8.11). |
| `call-origin-v1` | Added call origin facts (§8.12). |
| `echo-v1` | Added echo requests on keepalives, with the optional members `echo` and `echoed` (§5.1, §6, §9), so that a side that slept can find out whether its session still works. |
| `approval-key-v1` | Added computer-to-computer desktop approval-key vouches and results (§3.10, §5.1, §6) and app approval operation admission (§8.3). |
| `approval-key-rsa-v1` | Added the negotiated RSA-2048 SPKI key form for app approval-key vouches (§3.10, §6), leaving P-256 vouches and frame members unchanged. |
| `deferred-v1` retired | Removed deferred calls: callosum no longer offers or negotiates `deferred-v1`, and a call still marked `deferred` is answered as §6 and §8.11 describe. |
| Daemon drain | Stated how a daemon drain treats calls (§8.7), and let `callosum.presence_answer`, `callosum.presence_request_status` and an open presence watch with an unanswered request for its device through it (§8.7, §8.9). An admitted change can be waiting for that answer, and refusing it held the drain open until its limit. No new wire vocabulary. |
| Reads of a restarting module | Took calls declared pure out of the unpinned fallback while their module restarts. Such a call now waits for the module without a ledger row, or is refused `fed_mutability_stale` (§8.8). No message changes. |
| One-step pairing prompt | Shortened the text of the confirmation for several computers at once (§3.10). It names every target, and adds a target's short fingerprint only if two have the same name, so that about five ordinary names fit the system prompt. No message changes. |
| Full review for long lists | When one prompt can't name every computer, the confirming computer sends the complete list as the daemon's full review, which the person reads and approves in Alfonso (§3.10). It refuses with `fed_prompt_too_long` only if no place can show a review. No message changes. |
| Android proof form | Added the Android forms of `pairing_attestation` (§3.6, §3.10) and `session_assertion` (§3.6.1), as proofs that earn no mark until computers can check them. In QR pairing and in sessions, computers without this change ignore them. In remote pairing, such a computer ends the ceremony when it gets the form. Also asked the phone to send its proof before it shows the words of a QR pairing (§3.6). |
| Checks before a phone saves a computer | Required the phone to look up a scanned key in its account's device list before it dials, and to ask the person after `granted` before it saves the computer (§3.6, §14d). No message changes. |
| `android-proof-v1` | Made the Android form of `pairing_attestation` (§3.6, §3.10) and of `session_assertion` (§3.6.1) count, with the states accepted, waiting, refused and withdrawn. App Attest frames and their results are unchanged. A computer without this change drops both Android forms outside remote pairing and gives no mark. |
| `android-approval-key-v1` | Let an Android phone register its approval key with the key's own certificates (§8.3), and tied that key to the phone's accepted proof (§3.6, §3.6.1). Requests and replies of iPhones and desktop apps are unchanged. A computer without this change answers `attestation_required`. |
| Restart announcement | Added the optional member `restarting` to the `fed_shutdown` goodbye of an ordinary session (§5.1, §9), so that a device can say that its computer restarts. Receivers without this change ignore it, and every other `bye` keeps its bytes. |
| Goodbye after an offline unpair | Added a goodbye in place of hello on a direct dial from a remembered device (§3.3, §9, §14). It uses the existing `fed_tombstoned` code and opens no session. |
| Asking on the same session | Stated the two orders on which a complete miss rests when an origin asks on the session that carried the change (§8.8): a call is admitted or refused before later frames of its session, and the first catalog comes only when that holds. No new wire vocabulary. |
| Several changes at once | Let an origin have several unsettled mutating calls on one session, queued in seq order, instead of one (§8.8). Made two things a MUST for the serving side that callosum always did: deciding ledgered calls in the order of their arrival, and ending an old session's admission before answering on a new one. No message changes. |
| QR pairing over the relay | Let a QR pairing session run over a relay pipe that the phone opens (§2.0.1, §3.6, §3.10, §14d). A computer without this change refuses the grant, and the phone reports no answer. A phone without it dials only the addresses in the code. No message, vector or QR code changes. |
| A change that still runs | Added the optional member `running` to `effect_status_result` and to the items of `effect_status_list_result` (§8.8). Without it, an origin that asked while its change still ran got the same answer as for a change that a crash had lost, and took the outcome as unknown for good. Receivers without this change ignore the member. |
| A full ledger makes room | At a ledger quota, the serving side deletes the peer's oldest confirmed rows before their grace is over, and refuses a call only if too few are left (§8.8). The grace counts only connected time, so a phone in ordinary use reached the quota after some weeks and could change nothing any more. No message changes. |
| A silent older session | An established session on which the peer no longer answers gives way to a new one at once, instead of taking part in the choice by attempt id (§2.1), and the goodbye of a replaced session gets 2 seconds (§3.5). The ids are random, so a phone that had changed its network was refused about every second time, for up to a minute, and always while a long answer to it was under way. No message changes. |
| Apps whose store can come back | Extended the rule of a fresh effect incarnation at each start to apps whose store a backup can bring back, and let phones whose store never is in a backup keep one (§8.8). Asked an app with earlier incarnations to confirm what they settled in one keepalive at the start of a session. No new wire vocabulary. |
| `presence-marks-v1` | Added the one-sided announcement that a computer accepts `marks: true` on `callosum.presence_watch` (§6). push-wire.md describes the member. No frame changes. |
| `presence-words-v1` | Defines the one-sided announcement that a computer accepts `words: true` on `callosum.presence_watch` (§6). Announced from 0.1.8 on. No frame changes. |
| `presence-result-v1` | Added the one-sided announcement that a computer accepts `results: true` on `callosum.presence_watch` (§6). push-wire.md describes the member. No frame changes. |
| `tap-key-v1` | Added `callosum.tap_key_register` and `callosum.tap_key_status` for a device's second key, which signs without asking the person (§8.3), and the attestation challenge for that key of an Android phone. push-wire.md describes the operations. No frame changes. |
| Quantum-safe links | Added a second key exchange, ML-KEM-768, inside the hellos (§3.11), with the optional hello member `link_kem` (§6), the setting `quantum_safe_link` (§13), the violations and closes that go with it (§12), a checklist (§14f) and the `link-kem-v1` vectors. The accepting side's hello now goes first and the dialing side answers it (§6); before, both were sent at once. A dialing side that can't use that hello sends a `bye` instead of its own (§6), and an accepting side that can't read the dialing side's first frame closes without one (§12). A phone that dials a computer without share sessions closes before its hello (§3.7). A version without this change connects as before, under the Noise keys alone. `fed-pairing-v1.2` replaces the one published case that had both hellos at once. |
| `introduce-v1` | Added introductions (§3.12): a computer that two others trust pairs them with each other without another code. Five closed frames on ordinary sessions between computers (§5.1, §6), and the class `computer` of the remote pairing permission (§3.10). The §3.8 wire is unchanged. A computer without this change takes no part. |
| `introduce-added-v1` | Added the optional `added` member on `introduce_open` (§3.12). A peer without the feature receives the original frame and does not grant the new computer permission on the strength of the introduction. Existing pairings are unchanged. |
| Names for machine ids | Said how a phone or an app finds the paired computer that a machine id means, if the pairing carried none (§6). No frame has changed. |
| Time for the second yes | The first yes starts the clock of a computer pairing's confirmation anew (§3.8). No frame changes, and a side without this ends the attempt 120 s after the claim as before. |
| Silent bridges | Corrected how a dead side of a leaf bridge is found (§3.9): a bridge that receives nothing ends with the silent ordinary session beside it, because the write-progress bound doesn't see small writes fail. No frame changes. |
| `app-version-v1` | Added the optional hello member `app_version` (§6), with which a phone or an app names its own version for display. A malformed one is ignored and never closes the session. Receivers without this change ignore the member. |
| `catalog-provides-v1` | Added the optional catalog module member `provides` (§7.1) for phone, sim and app peers ([samples](../test-vectors/catalog-provides-v1/README.md)). A computer's catalog bytes are unchanged. |
| `restoring` | Added the host reason `restoring` to the hint on `fed_target_unavailable` (§8.5), and said that a sender may keep a change that never ran for as long as that word comes. No frame changes. |
| Goodbye after unpairing | A phone, simulator or app hears `fed_tombstoned` after local unpairing or removal from the account list (§9). Computers keep their previous codes. No frame changes. |
| Goodbye to an unpaired computer | Computers now get the same `fed_tombstoned` goodbye as other devices, on an existing session or at the next direct dial (§3.3, §9). Callosum 0.1.6 and earlier treat it as a failed connection. No frame changes. |
