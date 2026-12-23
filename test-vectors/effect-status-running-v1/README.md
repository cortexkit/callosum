# Vectors for a change that still runs, version 1

These vectors pin the optional member `running` in the answers to a question
about a change's outcome (fed-wire §8.8). They stand next to
`fed-wire/headers.jsonl` and `fed-wire/effects-v2.jsonl`, which stay as they are:
a computer that doesn't know the member writes the headers in those files.

- `written.json`: headers that callosum writes, by its production builders. They
  show a change that still runs in a single answer and in a list, each beside a
  change with no outcome that doesn't run any more.
- `read.json`: headers and what callosum's decoder makes of them. `running` is
  the value it found, in the order of the items for a list. `refused_field` names
  the member that makes a header a protocol violation instead.

`running` never decides alone. A receiver first checks `ledger_epoch` as in every
status answer.

The production-comparison test is:

```sh
cargo test --locked -p cortexkit-fed-core --test it effect_status_running_vectors
```

To regenerate into a new folder at the checkout root (the test runs with the
crate as its working directory):

```sh
RUNNING_VECTOR_OUTPUT=../../running-vector-output cargo test --locked -p cortexkit-fed-core --test it effect_status_running_vectors
```

For a published change, create a new version rather than editing this release.
`SHA256SUMS` covers this README and the two JSON files. The repository's
`test-vectors/scan-vendored-ids.py` pins all four files for downstream consumers.
