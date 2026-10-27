# app-attest-v1

Inputs for callosum's offline App Attest verifier (fed-wire r6.9 §3.6 and §3.6.1).

- `sample-323.json` is a real capture from a production (TestFlight 323) Alfonso build on an
  iPhone. It holds `app_id`, `build`, `key_id`, one `attestation` and two `assertions`, all
  unpadded base64url. They are made over the fixed test handshake hash
  `h = SHA-256("ck-attest-vector-h-v1")` =
  `a721e77921fe38793a9d31e0afb89be861722376964385cfec745a3f0f9e201a`, so the attestation's
  clientDataHash is `SHA-256(SHA-256("ckpair-attest-v1" || h))` and each assertion's is
  `SHA-256(SHA-256("ck-session-assert-v1" || h))`. The key was generated only for this capture.
  The assertion counters are 1 and 2. Every authenticator data has the ED flag set and carries a
  CBOR extensions map, so an assertion's authenticatorData is 101 bytes, not 37.
- `apple-app-attestation-root-ca.der` is Apple's App Attestation Root CA, fetched from
  `https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem` on 2026-10-27,
   with SHA-256 `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932`.

## Generated cases

`cases.json` records outcomes from fed-core's production verifier and AAGUID
classifier. `inputs` names JSON-pointer references into `sample-323.json` and any
overrides; unless overridden, cases use that sample's app/key, the pinned root,
the README handshake hash, the pairing derivation for attestation, and the session
derivation with previous counter 0 for assertions. Certificate and authData flips
are applied after CBOR decoding and then re-encoded. Truncated input is the first
10 bytes of the sample attestation; garbage is `ff ff`.

The development case changes only the parsed AAGUID field before classification:
changing the signed attestation would correctly fail its nonce check first.
The no-ED assertion and alternate self-signed P-384 root use generated test keys;
only their stable verifier outcomes, not random key material, are recorded.

Regenerate with:

```sh
UPDATE_APP_ATTEST_VECTORS=1 cargo test --locked -p fed-core --lib app_attest::tests::app_attest_generated_vectors_match
```

Without the environment variable, the test regenerates in memory and compares
the bytes. The real assertions also prove Apple's double hash: ECDSA verifies the
nonce as a message (hashing it again), not as a prehashed digest. The certificate
chain uses P-384/SHA-384 for root→intermediate but P-384/SHA-256 for
intermediate→leaf; the attested leaf public key itself is P-256.
