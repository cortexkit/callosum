# add-computer-wire: adding a computer with one code (v1)

A person adds a new computer to their account and connects it with their other
computers. They carry one code from the new computer's screen to a device that is
already theirs, by scanning or typing it, and confirm there. Nobody signs in on the
new computer.

This document covers the code, the exchange between the two devices and the statement
for the person's other computers. The `cortexkit-add-computer` crate implements it, and
the samples in `test-vectors/add-computer-v1` are normative for the bytes. The account
service's routes are not part of it.

**Status:** the code is public only when Connected Devices says so in its release notes.

## 1. Roles and trust

- **N**, the new computer, makes the code. **P**, the approver, is a phone or a computer
  in the account. The **service** carries the messages.
- The service must not be able to put a device of its own in the place of N or P. It can
  stop the exchange at any time.
- What a person saw on P is the upper limit of which existing computers N is connected with.

## 2. The code

N draws two independent secrets for each request: eight decimal digits (each value from
`00000000` to `99999999` is equally likely) and 32 random bytes. The service assigns the
**finder**, four decimal digits that are unique among the open requests.

- **To type:** the finder and the eight digits, shown as `4711 8302 5519`. A reader drops
  spaces and hyphens and then needs exactly twelve ASCII digits.
- **To scan:** `https://cortexkit.io/add#<finder>.<secret>`, with the 32 bytes as 43
  characters of base64url without padding. A reader accepts exactly this form. An app
  that is opened by such an address MUST ignore the part after `#` and read the code
  with its own camera. Otherwise a link in a message could start an approval.

Neither secret is ever sent, logged or stored. Only the finder goes to the service.

A code lives at most ten minutes. Its first `m1` uses it up, whether that is right or
wrong, for both secrets. N then needs a new request with new secrets. A restart ends
the request as well.

## 3. The exchange

CPace as in `draft-irtf-cfrg-cpace-18`, suite `CPACE-RISTR255-SHA512`, with initiator
and responder roles. N is the initiator (A) and P the responder (B). `lv_cat` is the
draft's function. `H` is SHA-512.

| Input | Value |
|---|---|
| `PRS` | the eight ASCII digits, or the 32 bytes |
| `CI` | `lv_cat("ck-add-computer/v1", kind)`; `kind` is `digits` or `qr` |
| `sid` | `H(lv_cat("ck-add-computer/v1", request, run))`; `request` is the request's id in ASCII, `run` is 32 random bytes |
| `ADa`, `ADb` | `new`, `approver` |

N computes one share for each kind, with an independent scalar for each. An encoding
that isn't a valid group element, or that is the neutral element, ends the exchange, and
so does a result that is the neutral element. P refuses an `m0` whose two shares are
equal, and each side refuses a share equal to one of its own.

**Confirmation,** as in section 9.4 of the draft: `mac_key = H("CPaceMac" || sid || ISK)`,
`Ta = HMAC-SHA-512(mac_key, lv_cat(Ya, ADa))`, `Tb = HMAC-SHA-512(mac_key, lv_cat(Yb, ADb))`.
Tags are compared in constant time.

**Messages.** Each is a JSON object in UTF-8 with exactly these members, strict as in
fed-wire §5.0. Bytes are base64url without padding. A receiver keeps the exact bytes that
it got, because the keys depend on them.

| | From | Members | At most |
|---|---|---|---|
| `m0` | N | `v` (the number 1), `run`, `digits` (Ya for that kind), `qr` (Ya for that kind) | 4,096 bytes |
| `m1` | P | `v`, `kind`, `share` (Yb), `tag` (Tb) | 4,096 bytes |
| `m2` | N | `tag` (Ta), `sealed` | 4,096 bytes |
| `m3` | P | `sealed` | 32,768 bytes |
| `m4` | N | `sealed` | 4,096 bytes |

N makes the request's id itself, a canonical ULID, and `m0` goes to the service with the
request. P gets both from the service. Another number in `v` means that one of the
two needs an update; it isn't a wrong code.

**Sealing.** `sealed` is ChaCha20-Poly1305 over the plaintext's UTF-8 bytes, with an
all-zero nonce and no associated data. Each key is used for one message:

`key = HKDF-SHA-512(salt = sid, ikm = ISK, info = lv_cat("ck-add-computer/v1", name, T), 32 bytes)`

`name` is `m2`, `m3` or `m4`. `T` is `H(lv_cat(...))` over the exact bytes of all messages
before it: `m0, m1` for `m2`; `m0, m1, m2` for `m3`; `m0, m1, m2, m3` for `m4`.

**Order.**

1. N makes `m0`. The service answers with the finder. N shows the code.
2. P gets `m0` for the finder and sends `m1`.
3. N checks `Tb`. If it's wrong, N sends nothing and the request is used up. If it's
   right, N hides the code and sends `m2`.
4. P checks `Ta`, opens `m2` and shows the question. Before this, P knows no name.
5. After the person's decision P sends `m3`.
6. N stores an approval durably as waiting, which gives nobody access, and sends `m4`.
7. Only after a valid `m4` with `stored: true` does P approve N at the service and hand out
   statements (§5). Without one, P sends no approval and no statement to anybody.

P takes `m4` only within 60 seconds after it sent `m3`, and not after a restart. Otherwise
it ends the request at the service. It approves at the service while the request lives, and
repeats that with the same bytes.

An approval that N has stored outlives the code. It ends when the service says that P
declined or that the request ended without an approval, when somebody takes the approval
back, or 24 hours after the time from which N may join. While one is undecided, N shows no
new code; it says that it waits for P. N joins no account for which it has no stored
approval.

No side sends anything twice with other content. A repeated request at the service
carries the same bytes.

**Counting guesses.** Each side counts before the guess can be used, durably:

- N counts a request as used up before it checks its `m1`. After ten requests that an `m1`
  used up without success within an hour, or thirty within a day, N makes no new one
  before the time is over, and says so.
- P counts a run before it sends `m1`. It makes one run for each input of the person,
  never a repeat by itself, and never a second run for the same `run`, whatever was typed.
  It stores `run` for that, and nothing that comes from the code.
  After ten runs without a valid `m2` within an hour, or thirty within a day, P refuses
  further ones before the time is over.

## 4. What the messages say

The plaintexts are JSON objects, strict as in fed-wire §5.0. A receiver ignores members
that it doesn't know, and refuses the message if a required one is missing or malformed.
An optional member that is there must have the right form, too.

These forms hold here and in the statement:

- An **account id** is a canonical ULID: 26 characters, `[0-7][0-9A-HJKMNP-TV-Z]{25}`.
- A **request's id** and an **enrollment id** have the same form as an account id.
- A **signing key's id** (`key_id`) is 1 to 64 characters of `[A-Za-z0-9._-]`.
- A **pairing id** is 1 to 96 characters of `[A-Za-z0-9:._-]`. It's compared as text.
- **Keys** are 64 lowercase hex characters. This crate checks the form only; whoever uses a
  key checks that it is a valid point.
- A **name** is in Unicode Normalization Form C (NFC) and has 1 to 64 bytes in UTF-8,
  without control characters and without `|`.

**`m2`, the new computer:**

| Member | |
|---|---|
| `device_key`, `ed25519`, `machine_key` | its three public keys, 64 lowercase hex characters each: Connected Devices' X25519 and Ed25519 keys and the vault's account machine key |
| `machine_id` | 32 lowercase hex characters |
| `name` | what the computer calls itself. It's the other side's word: show it as text and never as proof |
| `platform` | `macos`, `windows` or `linux` |
| `member` | optional: `{"account","enrollment_id"}` if it is in an account already: the account id, and its id in the account's signed device list. The exchange then only connects it with other computers, and `account` in `m3` has to be the same account: P refuses to approve another one, and N refuses such an `m3` |

**`m3`, the decision.** `{"decision":"no"}`, or:

| Member | |
|---|---|
| `decision` | `add` |
| `approval_id` | 16 random bytes, 32 lowercase hex characters |
| `account` | `{"id","key_id","public_key"}`: the account and its signing key, as P has verified them. N refuses to join if the service names others |
| `approver` | `{"device_key","ed25519","class","name"}`; `class` is `computer` or `phone`. A computer has to add `machine_id`, and a phone must not. Alfonso on a computer isn't an approver of its own: Connected Devices there is |
| `proof` | optional, only from a phone: its proof of a release build, see below |
| `computers` | up to 50 of `{"device_key","machine_id","name"}`: the computers that the question named, without the approver, without the entry in `replaces` and without repeats of a key or a machine id. It can be empty. The values are the ones bound at P's own pairings, never ones from the account's list |
| `replaces` | optional: the `device_key` of an earlier entry of the same computer that this one replaces. Never N's own key, also not among `computers`: both sides refuse that |
| `effective_after_ms` | `0` or `600000`. The longer one if the service didn't say that both are on the same network |

**The proof of a release build** has the forms of fed-wire §3.6, without `type`:
`{"format":"app-attest","key_id","attestation"}` or
`{"format":"android-key-attestation","chain":[…]}` with 1 to 10 certificates. All bytes are
base64url without padding. The challenge is
`SHA-256("ck-add-computer-attest-v1" || T)`, with the `T` of `m3`. An Android key is made
with it as the attestation challenge; App Attest's `clientDataHash` is its SHA-256. The
crate gives the challenge to both sides and checks only the form. N checks the proof as
fed-wire §3.6 says. A proof that isn't good earns no mark and doesn't stop the rest.

**`m4`, the receipt:** `{"stored":true}`, or `{"stored":false,"reason":"<code>"}` with
`account_not_accepted`, `storage` or `expired`.

## 5. The statement of a phone

A phone tells the computers that it's paired with about N by a signed statement. A
computer that approves needs none: it is paired with N by the exchange and introduces N
to the others (fed-wire §3.12).

The statement is canonical JSON (RFC 8785) with exactly these members:

```json
{
  "account": "01J…",
  "approval_id": "<32 hex>",
  "approver": "<the phone's device key, 64 hex>",
  "computer": {
    "device_key": "<64 hex>",
    "ed25519": "<64 hex>",
    "machine_id": "<32 hex>",
    "machine_key": "<64 hex>",
    "name": "Test Mac"
  },
  "effective_after_ms": 600000,
  "enrollment_id": "01J…",
  "expires_at_ms": 1798999999000,
  "for": [
    {"device_key": "<64 hex>", "pairing_id": "<pairing id of the phone there>"}
  ],
  "issued_at_ms": 1798740799000,
  "request": "01J…",
  "run": "<64 hex>",
  "v": "ck-add-computer-statement/v1"
}
```

- `for` has 1 to 50 entries, in ascending order of `device_key`, without repeats. Each is one
  of the `computers` in `m3`.
- `replaces`, 64 hex characters, is there only if `m3` has it.
- The new computer's own key stands only in `computer`, never in `approver`, `for` or
  `replaces`. A receiver refuses such a statement.
- `enrollment_id` is the new computer's id in the account's signed device list. For a
  computer that joins by this exchange, that's the request's id. For one with `member` in
  `m2` it's the id given there. A receiver uses it to tell this membership from a later one.
- `request` is the request's id in both cases. When an approval is taken back, the service
  names it by this id.
- `name` is the name from `m2`, as the person saw it.
- A receiver takes a statement for the first time only before `expires_at_ms`, and refuses
  one whose `issued_at_ms` is more than five minutes ahead of its own clock. What follows
  from a statement that it has taken no longer depends on that time.
- Times are Unix milliseconds. `expires_at_ms` is later than
  `issued_at_ms` by 1 to 604,800,000 (seven days).
- The phone signs the UTF-8 bytes with ECDSA P-256 and SHA-256, with the approval key that the
  receiving computer has registered for this pairing. If the computers know different keys of
  the phone, it makes one statement for each key, naming only the computers that know it.
  The signature is DER with the lower `s`, as base64url without padding.
- It travels as `{"statement":"<the exact text>","signature":"<base64url>"}`, always in a
  JSON array of 1 to 4 of them, one for each key. A receiver takes the one that names it and
  is signed with the key that it knows. The phone
  delivers it on its own session, and the service keeps it for computers that are away.
  The receiver checks the signature over the exact text before it parses it, and refuses
  a text that isn't its own canonical form. Who delivered it doesn't matter.

**One signature for the account and the computers.** A key that asks the person for every
single use can't sign twice after one check. If a phone has one key for the account and
for its computers, it may sign this line instead of the two texts:

`ck-phone-device-add-both-v1|<A>|<S>`

`A` is the SHA-256 of the transcript of the account's approval (the account service's
`ck-phone-device-add-v1`), `S` that of the statement's exact text, each as 64 lowercase
hex characters. The line is signed like a statement.

- The entry in the array then has a third member, `"approval_sha256":"<A>"`. A receiver
  makes `S` from the text that it got and checks the signature over the line. With this
  member it accepts no signature over the text alone, and without it none over the line.
- The account service gets the same signature with `S` and makes `A` itself. Its contract
  has the form.
- The phone knows both texts when it shows the question. It may sign at the person's check,
  before `m3` goes out, but it sends the signature to nobody before a valid `m4` with
  `stored: true`. Without that it forgets it.

What a computer checks before a statement counts is part of Connected Devices' contract.

When a saved approval from the exchange or a phone's statement writes a pairing
between two computers, each computer grants the other the `computer` class of
its remote pairing permission. This lets the two computers introduce computers
added later, without another question where the permission applies. When an
approving computer introduces N to another computer, that other computer grants
the class only if it receives `"added":true` and accepts on the introducer's
permission without a question (fed-wire §3.12). A mark or an unconfirmed restore
still calls for a question. A pairing that already stands is unchanged; this rule
does not give a phone or an app any new permission.
