# share-v2-vectors-v1.0

First published share-v2 corpus. The published `../share-v1/` corpus is unchanged.
The wire contract is `docs/fed-wire.md` §3.7, §5, §8.10 and §10.

These files are generated from callosum's production builders, parsers and serving
path. They are not independently hand-encoded examples. The comparison tests
regenerate the observations in memory and compare every byte with this release.

| file | contents |
|---|---|
| `wire.json` | share hello and framed header bytes; both-hello negotiation matrix; false and non-boolean framing violations; exact and over-cap body declarations, including the smaller receive cap and v1 rejection |
| `negotiation.json` | real hello/ready exchanges across v1/v2 requests, boot-sweep readiness and local-catalog readiness; the app's ordinary framed-call feature does not select share framing |
| `admission.json` | framed body bytes and stored digest; dispatch through the framed management path; replay on a second session after catalog withdrawal; canonical-head replay; changed-payload conflict; payload refusals; `not_run` catalog recheck; every framing failure, all without `never_ran` |
| `budgets.json` | exact 64-call and 84-MiB declared-byte boundaries, charging replays and refusals; the next declaration is rejected without its body being sent |
| `lifecycle.json` | newest-wins with large detached calls; per-peer reservation backpressure and release; a framed running row made ambiguous by the boot sweep |
| `SHA256SUMS` | SHA-256 of the five JSON files and this README |

Headers and bodies marked `_hex` contain exact bytes. Result headers use a fixed
UUIDv7 in place of the freshly minted runtime id, through the production result
builder; the serving tests assert the original result before normalization.
Budget and lifecycle cases describe large transfers rather than repeating many
MiB of identical payload in the corpus. The executable generators construct and
send those transfers through the real Noise/session/serving path.

## Regeneration and verification

Run on the Linux build server from the checkout root (no `cd` in the remote job):

```sh
SHARE_V2_GENERATE=1 cargo test --locked -p fed-core -p fed-module --lib share_v2_ -- --nocapture
cargo test --locked -p fed-core -p fed-module --lib share_v2_
```

The producers are `crates/fed-core/src/session_share_tests.rs` (`share_v2`) and
`crates/fed-module/src/runtime/share_serving_tests.rs` (`share_v2_*_vectors_match_production`).
Regeneration writes only the JSON files. Generate SHA256SUMS from the resulting
bytes and update the release pins in `test-vectors/scan-vendored-ids.py`.

A published release is immutable. Any later production-driven change is a new
release, never a rewrite of this tag's bytes.
