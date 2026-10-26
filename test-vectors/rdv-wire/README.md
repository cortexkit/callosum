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
  the tolerant snapshot parser. Regenerate with
  `UPDATE_REGISTRY_CAPABILITIES_VECTORS=1 cargo test --locked -p fed-core --lib
  rdv::message::tests::registry_capabilities_generated_vectors_match`; without
  the environment variable the test byte-compares the committed output.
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
