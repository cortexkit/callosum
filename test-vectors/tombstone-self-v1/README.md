# Signed tombstone frames

`frames.json` contains the exact WebSocket text in each `frame` string, the headers
sent on that connection's upgrade, and the test account's public signing key.
All of the tokens and keys are fixtures. Missing `self` means **unknown**, never
“somebody else removed it.”

| Case | What it shows |
| --- | --- |
| `live-self-opted-in` | A device leaves; the connected observer gets `self: true`. |
| `live-self-legacy` | The same live removal on a connection without the header omits `self`. |
| `reconnect-self-legacy-to-opted-in` | The legacy observer reconnects with the header before acknowledging; replay adds `self: true`. |
| `live-other-opted-in` | Another device removes the target; the connected observer gets `self: false`. |
| `live-other-legacy` | The same live removal on a connection without the header omits `self`. |
| `reconnect-other-opted-in-to-legacy` | The opted-in observer reconnects without the header before acknowledging; replay omits `self`. |
| `replay-self-opted-in` | An observer offline during self-removal reconnects with the header and gets `self: true`. |
| `replay-self-legacy` | An observer offline during self-removal reconnects without the header and gets no `self`. |
| `replay-other-opted-in` | An observer offline during removal by another device reconnects with the header and gets `self: false`. |
| `replay-other-legacy` | An observer offline during removal by another device reconnects without the header and gets no `self`. |
| `replay-unknown-origin-opted-in` | The observer opts in, but replay omits `self` because no origin is stored. |

For the unknown-origin case the test removes a device through the real service,
then sets `backlog.removal_self` to SQL `NULL` for the receiving device's row.
That is how a row written before the column existed reads after it is added.

To verify a frame, parse the string and match the envelope's `key_id` to
`account_signing_key.key_id`. As specified in `vendor/contracts/callosum/rdv-wire.md`
§§1.2 and 5.1, serialize the **payload** as UTF-8 JSON with keys sorted bytewise
and no insignificant whitespace (include `self` only if present). Compute
SHA-256 of those bytes, then verify the hex-decoded `sig_hex` as an Ed25519
signature over that digest with the hex-decoded `ed25519_pubkey_hex`.

From `workers/rendezvous`, compare the recorded JSON and its checksum byte for byte:

```sh
bun run vitest run --config test/removals-other.config.mjs --max-workers=1 --no-isolate test/tombstone-self.integration.ts
```

Prefix the same command with `UPDATE_TOMBSTONE_SELF_VECTORS=1` to rewrite both
`frames.json` and `SHA256SUMS` from service frames.
