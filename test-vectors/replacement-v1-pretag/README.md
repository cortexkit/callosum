# Whether this computer was replaced (`replacement/v1`), pre-tag samples

Pre-tag means: recorded from production code before the release tag of the
feature is cut.

`cases.json` records replies, refusals and watch notices of `callosum.replacement_read`,
`callosum.replacement_watch` and `callosum.replacement_keep`, driven through the
production management handler (`FedModuleHandler`) over an in-process module
connection with a real SQLite store and scripted `operator.confirm` answers from
the CortexKit service. The rules are in
[Whether this computer was replaced](../../docs/push-wire.md#whether-this-computer-was-replaced).

- `version` is `replacement-v1-pretag`.
- Each entry of `cases` has a `name`, a `caller` label, the `request` body
  (`{"method": ..., "params": ...}`), and the bare `reply` or `error` body of the
  SUBC frame. `name` and the `caller` label are not on the wire; the `request` is.
- `watch` holds `caller`, `request` and `notices`: every notice the watch sent, in
  arrival order (`null` -> `replaced` -> `kept`).

`replacement/v1` is announced in `capabilities.provides`. Read and watch are for
any local caller and never federated; keep is for a direct caller only, behind
the service's "Verify it's you".

Fixed values in these samples:

- All computers and keys are synthetic. This computer's synthetic X25519 public
  key is `7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13`.
- An `id` is computed, not random: the first 32 lowercase hex characters of
  SHA-256 over the UTF-8 bytes `ck-replacement|v1|<x25519_pubkey_hex>|<at_ms>`.
  With this key and `at_ms` 1798286400000, `id` is
  `9f8405f81a72fafbba4d45fb33404834`; with `at_ms` 1798286460000, it is
  `742033eb583fa53b346977c61420e9c3`. **Readers treat `id` as an opaque string.**
- `at_ms` in replies and notices is a JSON number (the account service's time).
  A reader may compare two `at_ms` with each other, but never with a time of its
  own clock. `by` is omitted when the account has no name for the other computer.
- In `keep_refused_other_id`, `id` is `00000000000000000000000000000000` (well
  formed, not the present row) so `detail.reason` is `not_current`. In
  `keep_refused_malformed_id` it is `not-hex` so `detail.reason` is `invalid_id`.
- `keep_refused_declined_confirmation` shows the person declining the service's
  question (`fed_operator_confirmation_refused`, `detail.reason: "declined"`).
  `keep_accepted_after_decline` is the very same request going through when the
  person confirms instead. `keep_accepted` shows a first confirmation for the
  present id; a second call for a row already `kept` answers the same body and
  asks nobody.

`SHA256SUMS` holds the SHA-256 of `cases.json`, and
`test-vectors/scan-vendored-ids.py` pins all three files of this folder.

## Verify or regenerate

Run on the Linux build server (`CARGO_PROFILE_DEV_DEBUG=line-tables-only` keeps
compilation memory low):

```sh
cargo test --locked -p fed-module --bin ck-callosum replacement_vectors_tests::replacement_vectors_match_production -- --exact
```

To write a fresh copy outside this folder, set `REPLACEMENT_V1_VECTOR_OUTPUT` to
an absolute output directory that exists; the test writes `cases.json` and
`SHA256SUMS` there and skips the comparison. Once published, never edit the files
of a tag: publish a new version folder with its own `SHA256SUMS` and pins in
`test-vectors/scan-vendored-ids.py`.
