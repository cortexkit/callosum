# rdv-wire cross-language golden vectors

The single source of truth for the rdv-wire canonical form (docs/rdv-wire.md
§1.2) and signature conformance. Two implementations consume these committed
bytes, so a TS↔Rust canonicalization divergence fails CI rather than shipping:

- the TypeScript rendezvous worker, which lives in the private
  `cortexkit-cloud` repository and keeps a byte-compared copy of this
  directory pinned to a callosum commit;
- the Rust types for rendezvous messages in `fed-core` (`crates/fed-core/src/rdv`).

This directory is the home. A change to any file lands here first, then
cortexkit-cloud moves its pin.

## What these vectors do NOT cover

They pin **shape**: bytes, ordering, field presence, signature validity. They
cannot see a divergence in **which side knows what a field MEANS**, because in
that class both sides parse successfully and both agree on the schema. A peer
that drops an unknown optional field is conformant by every check here.

That matters because fed deploys in two independently shipped halves — the
rendezvous worker and the daemon — so one side routinely runs code the other
does not yet have. A same-repo test suite cannot construct that condition at
all, since it builds both halves from one tree.

The question these vectors will not answer for you: **for each optional field,
what does its absence mean to a peer that never learned it?** Where absence is
benign, a default is fine. Where absence INVERTS the meaning — a flag that
suppresses an action, or an identity that prevents a second application — the
receiver must prove it understood and the sender must treat missing proof as
failure. Fed's one such field, `mutating`, is closed by capability negotiation
rather than by anything in this directory: it is emitted only to a peer that
negotiated `effects-v1`, and a mutating call to a peer that did not is REFUSED
rather than downgraded to a pure one.

So: green vectors mean the wire agrees on form. They do not mean two versions
agree on behaviour.

- `canonical-valid.jsonl` — each line `{name, value, canonical}`: feeding
  `value` (any key order) through the canonicalizer MUST produce exactly
  the `canonical` string (byte-for-byte, UTF-8). Anchors key-sort at every
  depth, decimal-string numerics, control-char escaping, literal NFC
  non-ASCII, array order preservation, and ordinary sorted keys named
  `__proto__` or `constructor`.
- `parse-reject.jsonl` — each line `{name, raw, reason}`: feeding the `raw`
  bytes to the strict rdv-wire parser MUST reject. Covers duplicate keys,
  JSON number literals in signed payloads, non-NFC strings, and
  non-minimal string escapes (solidus, uppercase hex, escaped printable),
  non-ASCII whitespace between tokens, BOMs, and non-object top-level values.
  Unicode escapes in the outer JSONL `raw` string decode to literal UTF-8
  bytes passed to the parser, not to escapes inside the tested document.
- `nesting-depth.jsonl` — each line `{name, array_depth, valid}`: wraps a
  string leaf in `array_depth` arrays under one root object. Both parsers
  MUST accept 128 total containers and reject the 129th.
- `candidate-record.jsonl` — each line `{name, value, canonical,
  expected_public_dial_order}`: a shared registry-row fixture for the
  candidate schema, canonical byte form, mandatory per-candidate
  provenance, and observed-before-self_reported public dial ordering.
- `candidate-cap.json` — the independently consumed LAN, public, and relay
  candidate limits. Rust asserts its exported wire constants match this file;
  the worker conformance runner pins the same values and its socket tests
  prove the worker accepts the public boundary and refuses one more.
- `registry-capabilities.jsonl` — Rust-generated parser cases, each
  `{name, raw, outcome, validation_message}`. `raw` is a canonical unsigned
  registry-snapshot payload to decode AFTER envelope verification; `outcome`
  is `accept` or `refuse`, and `validation_message` is null on acceptance or
  the exact typed validation refusal. Covers legacy absence, empty and populated
  lists, token/count/order boundaries, and forward-compatible unknown tokens.
  Rust also checks the same rows in deltas and join notifications, including
  the tolerant snapshot parser. `registry-capabilities-v1.1.jsonl` repeats
  every v1.0 line unchanged and adds row cases for the Ed25519 key spelling:
  a row's `ed25519_pubkey_hex` must be exactly 64 lowercase hex characters
  (uppercase, 62 characters and a non-hex character are refused). Whether the
  key is a usable curve point is not checked, because the service does not
  check it. Regenerate v1.1 with
  `UPDATE_REGISTRY_CAPABILITIES_VECTORS=1 cargo test --locked -p cortexkit-fed-core --lib
  rdv::message::tests::registry_capabilities_generated_vectors_match`; without
  the environment variable the test byte-compares both committed versions.
  The published v1.0 file is never rewritten.
- `capabilities-put-replies.json` — the real replies of `PUT /v1/device/capabilities`
  (§3.5), generated by cortexkit-cloud from the live route: 16 cases, each with its
  request, status, content-type and exact body text, one per row of the §3.5 reply
  table. Copied byte for byte from cortexkit-cloud; its digest is pinned in
  `scan-vendored-ids.py`. A client decodes refusals on `error` only.
- `device-record.jsonl` — device-record assertions, authored in TypeScript:
  the rendezvous worker's signed statement of a device's enrolled keys and
  device epoch, signed with the worker's cloud signing key. The lines cover
  signature-domain separation, temporal checks, account binding, and the
  device-epoch rollback and conflict rules. Rust and TypeScript consume every
  line with field-specific outcomes; `r1-a4-ttl-pin` pins the one-hour TTL.
- `epoch-push-producer-signed.json` — an epoch-push token minted by the
  account worker's own signing function (`signEpochPush`), so a change to the
  claims the producer emits shows up as a diff here. The script that mints it
  lives beside that producer in cortexkit-cloud; regenerated bytes land here
  first.
- `epoch-push-claims.jsonl` (v1.0) and `epoch-push-claims-v1.1.jsonl` — the
  `epoch_push` JWS claim shapes a device accepts and refuses (`docs/rdv-wire.md` §6.4.1), each line
  `{vector_id, case, jws_payload, expected, expected_new_epoch?}`. v1.1 repeats
  every v1.0 line unchanged and adds the decimal-string bound: a `new_epoch`
  string above 2^53 − 1 is refused exactly as the number is. v1.0 stays
  byte-for-byte as published.
- `hub-descriptor.jsonl` — TypeScript-produced account-signed hub descriptors
  (§6.4.2), copied byte for byte from cortexkit-cloud's rendezvous fixtures;
  `scan-vendored-ids.py` pins their digest. Each line carries
  `{name, account_signing_key, reader_account_ulid, now_ms, envelope, expect}`.
  The six cases cover acceptance and the ordered `wrong_key`, `bad_signature`,
  `wrong_type`, `wrong_account`, and `expired` refusals. The fed-core test uses
  the shared envelope signature verifier and test-local field checks; ck-bus
  is the runtime reader, not callosum.

Signature conformance: a fixed Ed25519 test keypair signs each canonical-valid
payload. Each side commits its signed fixtures (`rust-signed.jsonl`,
`ts-signed.jsonl`), and a CI test verifies the OTHER language's signatures, so
the loop is bidirectional (TS verifies Rust-signed, Rust verifies TS-signed).
The fixed keypair lives in `signing-key.json` (test-only, never a real
device or account key).

Except for the explicitly producer-generated and Rust-generated files above,
these files are hand-authored and normative. Regenerating `canonical`
strings from an implementation would let a buggy canonicalizer define its
own truth; edits here are reviewed as a spec change.

A published file is never edited. A change to one is published as a new
version beside it (`<name>-v1.1.jsonl`), and `SHA256SUMS` lists every such
versioned file with its digest. `scan-vendored-ids.py` pins both, so a byte
change to a published version fails the scan.
## Device approval notices

`device-approval-notices.jsonl` is generated by the production closed payload
builders, `SignedEnvelope::sign` and receipt builders in `fed-core`. Each line
contains `account_signing_key` (the verification pin), `frame` (a signed server
message), and `ack` (the matching receipt-only client message). The signing seed
is the public test-only value `[42; 32]`, never an installed account key. The
corpus covers the six notice types, both target rosters and non-null closed
predecessor tuples for both rosters; it is an outgoing
contract pinned by `scan-vendored-ids.py`.

Regenerate in the checkout with:

```sh
cargo test --locked -p fed-core --lib rdv::approval_notices::tests::print_device_approval_notice_vectors -- --ignored --nocapture
```

The ignored generator writes the JSONL file and prints the same bytes. Update
the scanner digest from those generated bytes. The ordinary
`notice_vectors_match_production_builders_and_verify` test compares the committed
file with freshly built bytes and verifies each signature and typed receipt.
