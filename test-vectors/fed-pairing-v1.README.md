# Federation QR pairing corpus provenance

`fed-pairing-v1/` is copied byte-for-byte from subconscious,
tag **`fed-pairing-v1.1`**, commit
**`49f80d6abbd360837853b4e4d13246bb5e8d195b`**, path
`vectors/fed-pairing-v1/`. Its original README and SHA256SUMS are preserved.
`scan-vendored-ids.py` pins all ten files, including the manifest itself.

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

The v1.1 frame tests also pin the three computer result builders (`granted`,
`declined`, `expired`) through the existing frame encoder and outer-record
writer. Both ordinary-session `pairing_result` refusal cases consume the exact
plain-IK encrypted records, including the post-hello nonce-1 case. The seven
phone-side strict-decoder violation cases are intentionally not interpreted by
callosum. The `stray_phone_then_granted` quarantine/drop behavior remains an
accept-path integration obligation rather than a pure codec claim.

`fed-module` now drives the responder state-machine cases through its TCP
listener in `runtime::qr_pairing_tests`, including foreign-then-legitimate
admission, barrier-synchronized competing claims, and quarantined stray traffic.
Those tests also check committed roster visibility, the three terminal frames,
window replacement, account rebinding, and fail-closed tombstone reads. The
ignored `qr_pairing::seeded_account_phone_pairs_through_daemon_accept_path` test
uses a real daemon with a seeded, account-key-bound verified device projection;
it does not depend on a live rendezvous server. Byte-exact deterministic response
transcripts remain the fed-core tests' responsibility; the live listener uses
fresh responder ephemeral keys.
