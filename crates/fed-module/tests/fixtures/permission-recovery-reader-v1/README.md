# Permission recovery reader replies

These samples come from Callosum's local management handler against a reopened
store containing an active hold with frozen evidence. `retried_hold` names that
stored incident; `hold` and `start` name a new incident. The reader writes neither.
`reserved:entorhinal` uses a daemon-attested route except in
`unattested_entorhinal`. The caller labels specify the route, not a request field.

Regenerate on the Linux build server with:

```sh
CK_CALLOSUM_WRITE_RECOVERY_READER_VECTORS="$PWD/recovery-reader-generated" \
  CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib \
  recovery_reader_reopens_the_hold_and_keeps_frozen_pages_and_denials_across_fleets
```

`SHA256SUMS` covers the exact bytes of `cases.json`. These are Callosum responses for
independent replay; verification against producer recordings has not been done.
