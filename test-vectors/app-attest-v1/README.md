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
