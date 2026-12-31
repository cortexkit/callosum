# Computer pairing operations v17 pretag

These are samples for v0.1.17 before that release is tagged.

This version adds a watch offer to replace an earlier pairing, a refreshed offer
when the earlier computer connects or disconnects, and a terminal notice that
names the earlier pairing that actually ended. Confirm binds the operator's yes
to the offered fingerprint. The samples show acceptance, refusal while the old
computer is connected, and the unchanged grant refusal without that consent.

`cases.json` is written by the test that runs the production pairing operations:

```sh
UPDATE_COMPUTER_PAIRING_VECTORS=1 cargo test --locked -p fed-runtime --lib computer_pairing::tests::vectors_match_production
```
