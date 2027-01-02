# Who removed this computer from its account, version 1

`cases.json` records the key book that the production handler gives Fonsos and Projects
(`reserved:entorhinal`), in the order in which the states follow each other on one computer.

- `removed_from_account` is there only while this computer is removed from its account.
- `by` is `other_device` or `this_computer`. Without `by`, an older version wrote the
  removal down, and nobody knows.
- `at_ms` names the removal: the same value is the same removal.
- `in_another_account_whose_work_is_not_confirmed` has `fleet_id: null` like a removed
  computer, but it isn't one.

No other reader gets the member. The contract is in `docs/push-wire.md`, "Who removed this
computer". The test in `crates/fed-runtime/src/fleet_carrier/removed_tests.rs` compares the
file with what the program says, and writes it if `WRITE_KEY_BOOK_OWN_REMOVAL_VECTORS` is set.
