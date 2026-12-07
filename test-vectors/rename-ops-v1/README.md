# Connected Devices rename operation, v1

`ops.json` records local `callosum.rename` requests and replies from the
production handler, with cloud replies supplied by a loopback test server.
Only direct callers (the `ck` command line and the trusted desktop app) may use
the operation.
It changes this computer's registry name, not its account label.

Each case has an ID, a caller label, a local management `request`, and an
`outcome` with either a `reply` or an `error`. Error examples include `detail`
when the handler supplied it. Use `error.code` for app decisions; messages
are examples, not identifiers.

For `fed_rename_refused`, use `error.detail.reason` to choose what to show:

| Reason | Meaning |
| --- | --- |
| `invalid_name` | The name failed local validation. |
| `cloud_refused` | The cloud rejected the request. When available, `detail.cloud_error` contains the cloud's code. |
| `cloud_unsupported` | The cloud doesn't support renaming yet. A different name won't help. |

## Name validation

Measure the name as UTF-8: it must be 1 through 64 bytes, inclusive. Refuse
Unicode general category **Cc** (Control, U+0000–U+001F and U+007F–U+009F),
category **Cs** (Surrogate, U+D800–U+DFFF), and the literal `|` (U+007C).
Unpaired surrogates cannot become a Rust UTF-8 string and are refused by JSON
decoding. A valid surrogate pair in a JSON escape represents one Unicode
scalar; measure that scalar's UTF-8 bytes.

The handler does not trim, normalize, or case-fold the name. The app must not
trim or normalize it either: validate and show the same string that it sends.
Leading and trailing spaces count toward the byte limit and are preserved.

## Verify or regenerate

```sh
cargo test --locked -p fed-module --lib rename_ops_vectors_match_production
RENAME_OP_VECTOR_OUTPUT=../../rename-vector-output/ops.json cargo test --locked -p fed-module --lib generate_rename_ops_vectors -- --ignored
```

Use a new output file when regenerating. `SHA256SUMS` pins this README and
the JSON; publish a new version instead of overwriting released bytes.
