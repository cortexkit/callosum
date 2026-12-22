# Android key attestation chains, version 1

Certificate chains with which callosum's verifier (`crates/fed-module/src/android_attest.rs`)
is tested. All files under `chains/` are unchanged copies from the `testdata/` folder of
Google's own verifier:

- Source: <https://github.com/android/keyattestation>, commit `a933713`
- License: Apache License 2.0, copied from there as `LICENSE`

Each `.pem` holds a chain with the attested key's certificate first and the root last. The
`.json` beside it holds what Google's verifier reads from the key's certificate; the
comments in `tegu/sdk36/TEE_EC_2026_ROOT.json` are Google's.

- `akita`, `blueline`, `caiman`, `frankel`, `sony-xperia10-iii`, `tegu`, `tokay`, `walleye`:
  recorded from real phones; they end in Google's RSA or ECDSA root.
- `marlin`: ends in Android's software root, whose private key is public. Refused.
- `invalid/malformed_rot_device_locked.pem`: recorded from a real phone that writes a true
  BOOLEAN as `01`, which DER forbids but which has one meaning. Accepted, despite the folder's
  name; it's the only recorded chain whose key has every property that a release proof needs.
- `invalid/tags_not_in_ascending_order.pem`: a real phone's chain whose key certificate was
  edited afterwards, so its signature doesn't verify. Refused for that, not for the order.
- `invalid/negative_certificates_issued.pem`, `invalid/out_of_bounds_certificates_issued.pem`
  and `p256_sha384_intermediate.pem`: made by Google's tests, with their own roots.
- `allow_while_on_body.pem`: a single certificate without its chain.

Left out: `complete_authlist.json`, which belongs to no chain, and `marlin/sdk29/metadata.txt`.

These chains were recorded by Google for its own test apps, so all of them are refused as
proof of the Alfonso app. `SHA256SUMS` covers every other file in this folder.
