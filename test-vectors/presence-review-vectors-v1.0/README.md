# Full operator review presence vectors, v1.0

These are Connected Devices' device-side samples for the not-yet-advertised
`presence-request-review/v1` capability. The Connected Devices module's
presence registry produces the watch notices, answer responses and internal
review results. The fixtures use a fixed clock, synthetic pairings, and a
synthetic P-256 signing key. No daemon SDK or live devices are involved.

- `any_approve` shows the same review on two devices, a replay with a smaller
  `remaining_ms`, the exact approve statement and signature, and the notice
  that closes the review on the other device after the answer.
- `signed_decisions` covers the remaining any/device scope and approve/decline
  combinations, with the exact signing input in each `statement` string
  (use its UTF-8 text, not the JSON string encoding of that text).
- `unsigned_decline` shows the only permitted unsigned decision.
- The refusal cases cover digest and canonical-header mismatch, either
  direction of a purpose mismatch, an expired signature, and a device-route
  watch whose advertised cap cannot fit the notice.

The recorded public key is the phone's uncompressed SEC1 P-256 approval key.
Signatures are DER ECDSA in standard base64; canonical reviews are in unpadded
base64url. The digest is bare lowercase hex SHA-256 of the canonical bytes.

Verify the pinned samples with:

```sh
cargo test --locked -p fed-module --lib presence_review_device_vectors_match_production
```

To regenerate into a scratch directory, set `PRESENCE_REVIEW_VECTOR_OUTPUT`
to that directory's absolute path before running the same test. Published
vectors are immutable: generate a new version if the wire bytes change.
