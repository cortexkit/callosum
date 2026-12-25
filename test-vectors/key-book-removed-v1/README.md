# The key book of a computer that was removed from its account, version 1

`cases.json` has three replies of `callosum.fleet_keybook_read` to a guard on the
same computer. See
[A computer that was removed from its account](../../docs/push-wire.md#a-computer-that-was-removed-from-its-account).

| Case | Meaning |
| --- | --- |
| `before_the_removal` | `fleet_id` is the computer's group. |
| `removed` | The account service said that the computer was removed. `fleet_id` is `null`, although the vault still names the group. The device, the other computers and `box_id` stay. |
| `back_in_the_account` | The computer signed in to the same account again. The book is the first one again. |

`callosum.fleet_keybook_watch` sends the same three objects. A guard treats this
`null` like any other: no shared permission counts here.

The production management handler, key book and SQLite store generate the
replies. Every id, key and time is synthetic.

## Verify or regenerate

```sh
cargo test --locked -p fed-module --lib key_book_removed_vectors_match_production
```

To generate a new copy outside this folder, set `WRITE_KEY_BOOK_REMOVED_VECTORS` to
an absolute file path. Published files never change; a change is a new version of
this folder. `SHA256SUMS` covers this README and `cases.json`, and
`test-vectors/scan-vendored-ids.py` pins all of them.
