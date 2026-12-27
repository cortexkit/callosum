# The key book of a computer that was removed from its account, version 2

`cases.json` has three replies of `callosum.fleet_keybook_read` to a guard on the
same computer. `callosum.fleet_keybook_watch` sends the same three objects.
See [A computer that was removed from its account](../../docs/push-wire.md#a-computer-that-was-removed-from-its-account).

| Case | Meaning |
| --- | --- |
| `before_the_removal` | `fleet_id` is the computer's group and `membership` is its initial value. |
| `removed` | The account service said that the computer was removed. `fleet_id` is `null` although the vault still names the group, and `membership` is absent. The device, the other computers and `box_id` stay. |
| `back_in_the_account` | The computer signed in to the same account again. The group is unchanged, but `membership` differs from the one before the removal. |

The production management handler, key book and SQLite store generate the
replies. Every id, key and time is synthetic; the test gives the store fixed
membership values so it can reproduce the bytes.

## Verify or regenerate

```sh
cargo test --locked -p fed-runtime --lib key_book_removed_vectors_match_production
```

To generate a new copy outside this folder, set `WRITE_KEY_BOOK_REMOVED_V2_VECTORS`
to an absolute file path. `SHA256SUMS` covers this README and `cases.json`, and
`test-vectors/scan-vendored-ids.py` pins all three files.
