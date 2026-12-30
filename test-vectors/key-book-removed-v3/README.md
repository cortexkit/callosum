# The key book during an account move, version 3

`cases.json` includes the earlier removal and return cases and adds a sign-in
to a different account. Before the person confirms the move, the key book's
`fleet_id` is `null` and `membership` is absent. After confirmation it reports
the group again with a new `membership`.

Generate the samples on Linux, from the repository root:

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only WRITE_KEY_BOOK_REMOVED_V3_VECTORS="$PWD/key-book-removed-v3-output.json" cargo test --locked -p fed-runtime --lib fleet_carrier::tests::removed_tests::key_book_removed_vectors_match_production -- --exact
```
