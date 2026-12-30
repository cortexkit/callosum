# Computer link v1

One synthetic `computer-link-v1` challenge and redemption, following the shared
cloud contract `computer-link-v1/contract-draft-2.md`. This is a Connected Devices
signer vector, not a recording of the hosted service.

The device uses 32 bytes of `08` for the X25519 private input and 32 bytes of `07`
for the Ed25519 seed. These are public test-only keys. `challenge_request` and
`link_request` are the JSON bodies, and `line` is the exact UTF-8 message signed
with no terminating newline. The digest covers the literal challenge, including
its `|`. The expected message and signature were produced independently using
Python `hashlib` and `cryptography`; the Rust test replays both HTTP requests.
