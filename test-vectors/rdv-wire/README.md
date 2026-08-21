# rdv-wire cross-language golden vectors

The single source of truth for the rdv-wire canonical form (docs/rdv-wire.md
§1.2) and signature conformance. Both the TypeScript rendezvous
(`workers/rendezvous`) and the Rust `fed-core` cloud vocabulary consume
these committed bytes, so a TS↔Rust canonicalization divergence fails CI
rather than shipping.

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
  non-ASCII, array order preservation.
- `parse-reject.jsonl` — each line `{name, raw, reason}`: feeding the `raw`
  bytes to the strict rdv-wire parser MUST reject. Covers duplicate keys,
  JSON number literals in signed payloads, non-NFC strings, and
  non-minimal string escapes (solidus, uppercase hex, escaped printable).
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
- `device-record.jsonl` — TS-authored A4 fed-cloud assertions covering
  signature-domain separation, temporal checks, account binding, and the
  device-epoch rollback/conflict rules. Rust and TypeScript consume every
  line with field-specific outcomes; `r1-a4-ttl-pin` pins the one-hour TTL.

Signature conformance (added by slices B and C): a fixed Ed25519 test
keypair signs each canonical-valid payload; each side commits its signed
fixtures and a CI test verifies the OTHER language's signatures, so the
loop is bidirectional (TS verifies Rust-signed, Rust verifies TS-signed).
The fixed keypair lives in `signing-key.json` (test-only, never a real
device or account key).

These files are hand-authored and normative. Regenerating `canonical`
strings from an implementation would let a buggy canonicalizer define its
own truth; edits here are reviewed as a spec change.
