# Fed QR pairing over the account relay v1

`transcripts.json` records five independent pairings. Every key, secret, token,
nonce, address, name and timestamp is a public **test value only**. Never reuse
these values in a real pairing. The App Attest object is a fixture for framing;
it is not a valid Apple attestation.

## What to check

- `relay_only`: Scan the code with no address. Check that the phone opens the
  pipe as side a and the computer gets an unsolicited side b grant. Check the
  phone's challenge, hello and ready exchange, then both Noise messages, the
  four confirmation words and the `granted` result.
- `direct_fallback`: Scan the code with one address. A listener that isn't the
  computer reads message 1 there and closes without answering. The pipe
  becomes ready before the listener closes. Check that the phone writes no
  binary data to the pipe before the direct stream closes. Check that the pipe
  message 1 uses a fresh ephemeral key and that the pairing ends `granted`.
- `app_attest`: Check the phone's encrypted `pairing_attestation` after
  message 2 and before the result. Check the plaintext frame after decryption.
- `declined`: Check the computer's encrypted `bye` with code
  `fed_pairing_declined`. The phone saves no pin.
- `target_offline`: Check the account service's `refusal` for `relay_open`.
  There is no grant, pipe, Noise handshake or saved pin.

## Reading the steps

Each case starts with `qr`, the exact scan text. A `text` field is the exact
UTF-8 WebSocket message payload. `wire_hex` is the complete binary record,
including the four-byte little-endian length. On `pipe` it is a WebSocket
binary message payload; on `direct` it is written to the stream. WebSocket
headers, masking and upgrades are not recorded. `plaintext_frame_hex` is the
whole fed-wire frame before Noise transport encryption. Messages 1 and 2 have
empty Noise payloads and no separate fed-wire plaintext frame.

`from` names the sender. The `eof` and `words` steps are local observations by
the phone on the indicated connection, not sent messages. The computer's
side b grant is included; its separate redemption isn't recorded. Both sides
compute the same words. Each case starts fresh; do not concatenate records
across cases.

Timing is not encoded. The phone starts the relay one second after the first
direct dial, or at once if there are no addresses left to try. A ready pipe
waits at most ten seconds while the direct handshake is in progress. The pipe
must be ready within fifteen seconds of the grant.

## Regeneration and verification

The fed-core test uses fixed keys with the production Noise, record, QR and
rendezvous codecs. To write a copy from the repository root:

```sh
FED_PAIRING_RELAY_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p cortexkit-fed-core --lib pairing::tests::relay_vectors::vectors_match_production_bytes -- --exact
```

Without the environment variable, the same test compares the published JSON
byte for byte. The fed-client test `pairing_relay_vector_order_matches_real_phone`
drives the production phone against a stand-in service and computer. It
compares the sequence of steps and the outcomes, not the randomly generated
Noise bytes. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files.
Publish changed samples as a new version instead of editing these.
