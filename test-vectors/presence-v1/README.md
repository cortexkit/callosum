# Phone presence v1

`cases.json` shows a presence notice and its end notice, what a reopened watch
receives with one request still open, a signed approval, a signed decline, an
unsigned decline, each answer refusal and each reason a request can be
unavailable. All identities and the approval key are synthetic.
`approval_public_key_sec1_hex` is the uncompressed SEC1 P-256 public key. The
`statement` strings are the exact canonical JSON bytes to verify; do not
reformat or append a newline. Signatures are DER ECDSA P-256 over the SHA-256
digest of those bytes, encoded as standard base64.

The production-backed comparison test lives in
`crates/fed-module/src/presence_tests.rs`. Run it against the published bytes:

```
cargo test --locked -p fed-module --lib presence_vectors_production_matches_published_samples
```

To regenerate into a scratch directory, set `PRESENCE_VECTOR_OUTPUT` to an
absolute path and run the same test. Published vectors stay unchanged: a new
version needs a new directory, its own `SHA256SUMS`, and each file's SHA-256
recorded in `test-vectors/scan-vendored-ids.py`, which checks that copies
elsewhere still match.
