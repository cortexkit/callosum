# Config consent v7.0: paired Desktop approvals

These samples use synthetic devices, settings and approval keys; the keys are
public test material. The statement version is still `ck-config-consent/v3`.
Earlier samples are unchanged: see `../config-consent-v3/` for the phone
statements and `../config-consent-v6.1/` for the latest key-operation samples.

## Statements

`statements.json` records results from the production verifier with a real test
store. A successful case includes the `consent.request` params, the returned
`elicitation_id` and the initial round (`0`), the plan digest and base revision,
and the answering device's current pairing and registered public key. The
`statement_b64url` and `signature_b64url` fields are the exact unpadded
base64url strings carried in Approvals' answered record. Decode them to get
the canonical JSON bytes and the signature. The recorded key forms are
uncompressed SEC1 for P-256 and DER SubjectPublicKeyInfo for RSA-2048.

- `desktop_p256`: accepts DER ECDSA with SHA-256 from the paired Desktop.
- `desktop_rsa2048`: accepts a 256-byte RSASSA-PKCS1-v1_5 signature with SHA-256.
- `desktop_key_removed`: refuses at `key` after the paired Desktop deleted its
  approval key. The signed statement itself did not change.
- `desktop_wrong_signer`: refuses at `signature`; a different device's key
  signed a statement naming the paired Desktop.
- `phone_rsa2048`: refuses at `key` even with a valid signature for the RSA key
  in the store. A phone pairing is only allowed to use P-256.

## Filing

`filings.json` runs the production `consent/v1` handler against a scripted
Approvals service. `desktop_key_only` files a `config_plan` card with only a
paired Desktop key in the store and accepts its signed answer.
`no_device_key` files no card and returns `approval_surface_unavailable`.
Only the random filing correlation is normalized in the recorded card body;
it is not part of the signed statement.

## Regeneration

From the repository root, write a copy to an untracked output directory:

```sh
CONFIG_CONSENT_VECTOR_OUTPUT_DIR="$PWD/vector-output" cargo test --locked -p fed-module --lib config_consent::tests::desktop_consent_vectors_match_production -- --exact
```

Without `CONFIG_CONSENT_VECTOR_OUTPUT_DIR`, the test compares the generated
JSON and `SHA256SUMS` with the published files byte for byte.
