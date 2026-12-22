# Android proof vectors, version 1

What an Android phone sends to prove that it runs the genuine app, and what it
and the computer's apps read about it afterwards (fed-wire §3.6, §3.6.1 and
§3.10; push-wire, `callosum.own_proof_read` and `callosum.devices_read`). All
files come from Callosum's production code:

- `frames.json`: the frame for a pairing by QR code, the one for a remote pairing
  and the one for an ordinary session. `challenge` is the 32-byte value computed
  from `handshake_hash`; it is the attestation challenge at pairing, and in a
  session the message for `SHA256withECDSA`. `header` is the frame's JSON header
  and `frame_hex` the whole frame. `attested_public_key` is the key that the
  chains attest and that signs the session, as an uncompressed point.
- `own-proof-read.json`: every answer of `callosum.own_proof_read`, also for a
  phone without a proof and for an iPhone.
- `devices-rows.json`: the phone's row in `callosum.devices_read` and in each
  notice of `callosum.devices_watch`, one for each `state` of `proof`. The phone
  isn't connected. `since_unix_ms` and `tunnel` are fixed here.

Everything is made up. The handshake hash is 32 times `11`, the phone is called
"Example phone", and its app is `io.example.phone` with a signing certificate
digest of 32 times `d1`. The chains end in a root that was made for these tests.
A released Callosum refuses them as `not_hardware`. The private keys behind the
certificates are 32 equal bytes (`11` for the attested key, `12`, `13` and `15`
for the ones above it), so nobody may use them for anything else.

An ECDSA signature differs each time a phone makes one. A reader checks the ones
here and never compares its own with them. The order of members doesn't matter.

The tests that compare these files with production code are:

```sh
cargo test --locked -p fed-module --lib -- android_frame_vectors own_proof_read_vectors devices_row_vectors
```

To generate new ones into a folder outside this one, set
`ANDROID_PROOF_VECTOR_OUTPUT` to its absolute path. For a published change, make a
new version rather than editing this one. `SHA256SUMS` covers this README and the
JSON files, and `test-vectors/scan-vendored-ids.py` pins all of them.
