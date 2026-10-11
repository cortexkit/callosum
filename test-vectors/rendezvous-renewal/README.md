# Device-token renewal vectors

`renewal.json` pins both POST requests and exact response text from the real
rendezvous routes, plus the UTF-8 possession-proof transcript and the observed
WebSocket close code/reason. Each applicable refusal includes its HTTP status,
body and `Retry-After` value. Proof-only refusals do not apply to empty-body
challenge issuance; `challenge_limit` only applies to issuance. These exclusions
are explicit in `not_applicable`.

The fixture uses deterministic device keys, account/device authority rows, a
fixed clock and fixed challenge randomness. It still enrolls through the real
routes, checks the real account worker binding, signs the transcript with
Ed25519, and exercises real challenge storage and token sealing. The private
seed and MAC-protected strings are test credentials, not production credentials.
The renewal reply has exactly `device_token` and `token_expires_at_ms`; decoding
the token body gives that same decimal-string expiry.

Generate from the workspace root with:

```sh
node workers/rendezvous/scripts/generate-renewal-vectors.mjs
```

Ordinary rendezvous tests compare the generated route observations to this
committed file byte for byte and never update it. The generator opts in through
`UPDATE_RENEWAL_VECTORS=1`, using Vitest's host-backed snapshot file I/O.

SHA-256 of `renewal.json`:
`db64c094b196eff84e75b1b411cf6b86b8e3c8c356baf0d1e877fe6773356edf`.
