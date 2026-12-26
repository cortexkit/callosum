# A computer that has to be paired again after this one's return (v1)

`cases.json` holds one complete `callosum.devices_read` reply from callosum's
production reply builder, with its `name`, `request` and `reply`. The keys, names,
addresses and times are synthetic.

- `needs_pairing_again`: this computer was removed from its account and joined it
  again. The other computer is in the account's signed list, but it saw the removal,
  so it refuses the pairing from before. Its `trust` is `suspended`, as for every
  computer that waits for a new pairing.

`trust` is `verified` again as soon as the two are paired again, or if a session
between them is up all the same. Phones, simulators and apps stay `verified` after
this computer's return, because they may not have ended the pairing. A
`callosum.devices_watch` snapshot has exactly the same shape as the reply.

Generate a copy in an output directory from the repository root:

```sh
DEVICES_COMPUTER_RETURNED_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-runtime --lib devices_watch::tests::a_computer_that_returned_names_the_ones_to_be_paired_again -- --exact
```

Without the environment variable, the same test compares the committed file
byte for byte. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files.
Publish changed samples as a new version instead of editing these.
