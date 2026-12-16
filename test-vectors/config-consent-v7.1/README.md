# Config consent v7.1: low-S P-256 Desktop approval

`statements.json` adds `desktop_p256_low_s`, a paired Desktop approval with a
low-S DER ECDSA signature. It uses exactly the same synthetic card, paired
identity, registered P-256 key and `ck-config-consent/v3` statement bytes as
`desktop_p256` in `../config-consent-v7.0/statements.json`. The v7.0 sample
has high S, and this one has been normalized to low S.
Connected Devices accepts both forms. The v7.0 files are unchanged.

The test verifies both signatures with the production verifier and checks the
regenerated low-S sample and checksums byte for byte. To generate a copy from
the repository root, use a writable, untracked output directory:

```sh
CONFIG_CONSENT_VECTOR_OUTPUT_DIR="$PWD/vector-output" cargo test --locked -p fed-module --lib config_consent::tests::desktop_consent_v71_p256_forms_match_production -- --exact
```
