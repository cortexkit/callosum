# Federation QR pairing corpus provenance

`fed-pairing-v1/` is copied byte-for-byte from subconscious,
tag **`fed-pairing-v1`**, commit
**`baac12268c006b51ca483db9fbc040b76d4bf311`**, path
`vectors/fed-pairing-v1/`. Its original README and SHA256SUMS are preserved.
`scan-vendored-ids.py` pins all nine files, including the manifest itself.

The canonical BIP-39 English wordlist was also fetched from
<https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt>.
Its full SHA-256 is
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`,
matching the vendored file and the publicly recorded digest at
<https://github.com/leo-aa88/bip39-in-c>. The crate includes the vendored file
directly, with no second copy.

The fed-core tests consume every QR case, all four handshake transcripts,
application PSK and three-output HKDF bytes, hashes, and confirmation words.
Responder tests cover each independent trial and its primitive trace, dummy
rejection, and the normal-IK-then-pairing outcome. A verified foreign or removed
key is only a **candidate** here: account checks, window transitions, atomic
claims, the foreign-then-legitimate admission sequence, prompts and wire writes
must be tested by the store/accept integration, not simulated by this pure core.
