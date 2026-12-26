# Device-access confirmation examples (v1.6)

`confirmation.json` shows both values of the new preview field `asks` and the
refusals when a save or reset can't get operator confirmation. Existing access
and session examples are unchanged. The requests use synthetic device keys.

The production handler test compares the checked-in JSON byte for byte:

```sh
cargo test --locked -p fed-runtime --lib device_access_confirmation_vectors
```

Before publishing a new version, set `WRITE_DEVICE_ACCESS_VECTORS=1` and run
that test to write its examples. From this directory, verify the sample and
README with `sha256sum -c SHA256SUMS`.
