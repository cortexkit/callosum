# A returned computer asks about shared permissions

`cases.json` contains the exact `consent.request` parameters Connected Devices sends to
Approvals, and which recorded answers allow permissions for all computers to count again.
It shows the question with no other computer named, with one, three and five, and with
hidden characters removed from names. `words` says each text of the card again as a phrase
with its values, so that an app can show the card in the person's language; the phrases are
listed in `ck-callosum --causes`. It is sent when Approvals has `card-words/v1`, and
`no-words` is the same card for an Approvals without it. A few texts read differently in `returned-computer-card-v1`.
The answer cases include a checked yes, a decline,
and records that do not change anything. All names, ids and devices are invented.

The test compares the checked-in files with output from the production filing and answer
handling code. To generate `cases.json` and `SHA256SUMS`, set
`CK_CALLOSUM_WRITE_RETURNED_CARD_VECTORS` to the output directory and run:

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib returned_computer_card_samples
```

See [the wire contract](../../docs/push-wire.md#use-the-permissions-without-waiting-for-the-others)
and [the answers recorded by Approvals](../consent-requester-callosum-v1/README.md).
