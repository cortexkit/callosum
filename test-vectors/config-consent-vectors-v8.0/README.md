# Config consent v8.0: this computer's Desktop key

`statements.json` contains signed local approvals and declines for P-256 SEC1
and RSA-2048 SPKI keys. The local fingerprint comes from the same status
builder that answers `callosum.local_approval_key_status`. All keys and cards
are synthetic. P-256 samples use low-S DER signatures: of the two equivalent
values for the ECDSA `S` component, the signature encodes the smaller one.
The verifier accepts either form, just as it does for paired Desktop answers.

The refusal cases cover a replaced local key and presenting either statement
version on the other route, even with the same key registered in both slots.
`filings.json` shows
what happens with only the local key when Approvals does and does not advertise
`config-plan-local/v1`. The production verifier authorizes only approvals; the
signed decline cases record the verifier's `decision` refusal and the daemon's
declined outcome.

The test runs the real Connected Devices filing and verification code. To
regenerate the JSON and checksums from the repository root, use a writable,
untracked output directory:

```sh
CONFIG_CONSENT_VECTOR_OUTPUT_DIR="$PWD/vector-output" cargo test --locked -p fed-module --lib config_consent::tests::local_config_consent_vectors_match_production -- --exact
```
