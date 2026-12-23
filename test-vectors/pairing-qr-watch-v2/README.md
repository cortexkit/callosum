# Pairing QR watch events v2

`events.json` keeps every case of [`pairing-qr-watch`](../pairing-qr-watch)
unchanged and adds two for a device that reached the computer over the account's
relay instead of a direct connection:

- `claimed_relay`: such a device claimed the window.
- `foreign_attempt_relay`: such a device had the code but isn't in the account.

In both, `source_addr` is the word `relay`. Nobody knows the device's address
then: the computer sees only the relay. So `source_addr` is either an IP address
without a port (IPv6 without brackets) or exactly `relay`. Show it as "over the
account" or the like, and never use it as an address to connect to.

The other reader rules of `pairing-qr-watch` apply unchanged. All relay attempts
of foreign devices together are one `foreign_attempt` per subscription, because
they have the same `source_addr`.

The cases come from the production watch projection and serializer. Generate a
copy in an output directory from the repository root:

```sh
PAIRING_QR_WATCH_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-module --lib pairing_qr::tests::watch_events::v2_vectors_match_production_builder -- --exact
```

Without the environment variable, the same test compares the committed file
byte for byte. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files.
Publish changed samples as a new version instead of editing these.
