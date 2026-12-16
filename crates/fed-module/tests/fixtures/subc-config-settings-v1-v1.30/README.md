# Subconscious fleet settings fixtures

These ten JSON files are copied byte for byte from `vectors/config-settings-v1/`
in Subconscious tag `config-settings-v1-v1.30`, commit
`552c4f92de59097d8b58b7c9055462443844a188`. The SHA-256 of the producer's full
`SHA256SUMS` is `34be1625701142aead3ffba4774b4ab4806784d02591543542c14c65d905790d`.
The local `SHA256SUMS` lists only the three fleet-record plans and seven daemon
deliveries replayed by Connected Devices; no fixture is rewritten.

From the Connected Devices repository root, replay them with:

```sh
cargo test --locked -p fed-module --lib fleet_carrier::tests::settings_samples_tests
```
