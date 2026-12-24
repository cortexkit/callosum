# Push-submit vectors v3.5

`cases.json` covers local admission for sealed payload version 3: its minimum
and maximum lengths, the lengths just outside those bounds, and an unknown
version, whose refusal has `detail.reason` `unknown_version`. The production
request validator and worker-body builder generate the forwarded request or
local refusal. The frames are synthetic; they are not ciphertext examples for a
phone to open. The earlier vectors are unchanged.

To regenerate a copy in an output directory from the repository root:

```sh
PUSH_SUBMIT_V3_5_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-module --bin ck-callosum push_submit_sealed_v3_5_vectors_match_production
```

Without the output variable the test compares against the checked-in bytes.
