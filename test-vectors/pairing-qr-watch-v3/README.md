# Pairing QR watch events v3

`events.json` keeps every case of [`pairing-qr-watch-v2`](../pairing-qr-watch-v2)
unchanged and adds one:

- `claimed_already_paired`: the device that claimed the window is paired with
  this computer already. The notice has one member more, `"already_paired":true`,
  behind `fingerprint`.

Without the member the device isn't paired, or the window is only for its proof
of a release build. The member is never `false`. If it's there, tell the person
before they type the words that the new pairing replaces the old one: the access
that was chosen for the device is forgotten, and it gets what this window gives.
Nothing changes until the pairing is confirmed.

The other reader rules of `pairing-qr-watch` and `pairing-qr-watch-v2` apply
unchanged.

The cases come from the production watch projection and serializer. Generate a
copy in an output directory from the repository root:

```sh
PAIRING_QR_WATCH_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-module --lib pairing_qr::tests::watch_events::v3_vectors_match_production_builder -- --exact
```

Without the environment variable, the same test compares the committed file
byte for byte. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files.
Publish changed samples as a new version instead of editing these.
