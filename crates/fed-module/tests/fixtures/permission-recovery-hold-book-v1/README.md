# Permission recovery hold in the fleet key book (v1)

Each case contains a local caller, a management request and the bare JSON notice or reply
from Connected Devices. The vault watch opens before `fleet.list` answers, then gets the
resolved fleet's hold. The remaining reads show the same hold for a legacy guard,
Approvals, and Agents and Projects. The last notice shows what the vault sees outside the
account. The IDs and key are sample data; the two random fields, `hold` and `membership`,
are represented by fixed strings after the test checks their real values and transitions.

`SHA256SUMS` covers the generated `cases.json`. To generate under
`crates/fed-runtime/hold-book-generated`:

```sh
CK_CALLOSUM_WRITE_HOLD_BOOK_VECTORS=hold-book-generated \
CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib \
  recovery_hold_books_use_the_resolved_fleet_for_every_reader
```

These are requests and expected replies for independent replay, not producer recordings.
