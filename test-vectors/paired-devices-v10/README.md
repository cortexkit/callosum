# Paired-device discovery vectors, version 10

The vault's view now includes `self.membership`, a local value that changes
when this computer is removed from its account. The value is absent while
`self.removed_from_account` is present and never appears in ck-bus's view.
The `removed_from_account_watch` case shows the value before removal, its absence
during removal and the new value after signing back in to the same account.
See [Noticing a removal while you were stopped](../../docs/push-wire.md#noticing-a-removal-while-you-were-stopped).

The production read and watch handlers generate the cases. All fixture identities
are synthetic. The test sets fixed membership values in the store and uses fixed
`fleet_since_ms` values for the desktop watch's wall-clock vouch times.

## Verify or regenerate

```sh
cargo test --locked -p fed-runtime --lib paired_devices_read::tests::vectors_match_production -- --exact
```

To generate a new copy outside this folder, set `WRITE_PAIRED_DEVICES_V10_VECTORS`
to an absolute file path. `SHA256SUMS` covers this README and `cases.json`, and
`test-vectors/scan-vendored-ids.py` pins all three files.
