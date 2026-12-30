# Computer pairing operations v16

The cases of [`computer-pairing-ops-v15`](../computer-pairing-ops-v15/README.md)
come first, unchanged. The new `watch_peer_still_paired` case shows the
optional `peer_still_paired: true` member while waiting, including while an
outgoing attempt is still unanswered. A successful pairing handshake removes
the member. Readers ignore members they do not recognize.

`cases.json` is written by the test that runs the production pairing operations:

```sh
UPDATE_COMPUTER_PAIRING_VECTORS=1 cargo test --locked -p fed-runtime --lib computer_pairing::tests::vectors_match_production
```
