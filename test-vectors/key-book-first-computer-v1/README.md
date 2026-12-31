# The key book of a first computer, version 1

`cases.json` records the key book that the production handler gives a guard on a
computer that has no other computer yet and whose vault has no group.

1. `before_the_vault_answers`: `fleet_id` is absent. Wait.
2. `no_group_yet`: `fleet_id` is `null` and `membership` is there. The vault said
   that there is no group. The vault has to make the first key now, because that
   key gives the group its name. A reader that refuses it here never gets a group.
3. `group_named_by_the_first_key`: the same book with the name from the vault.

A computer that is outside its account has `null`, too, but no `membership`:
see [`key-book-removed-v3`](../key-book-removed-v3/README.md).

Generate the samples from the repository root:

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only WRITE_KEY_BOOK_FIRST_COMPUTER_VECTORS="$PWD/key-book-first-computer-v1-output.json" cargo test --locked -p fed-runtime --lib fleet_carrier::tests::removed_tests::key_book_first_computer_vectors_match_production -- --exact
```
