# Local push-target discovery vectors v2

`cases.json` adds `complete` to successful `callosum.push_targets_read` replies.
It shows a complete roster with different hosted outcomes, a complete empty
roster, and incomplete rosters with one phone or every phone withheld. A hosted
lookup error and an unreadable removal state are different: the first is an
error on a returned phone, the second leaves the phone out. The local refusal
cases are unchanged. The production reply builder and refusal paths generate
the cases. The published v1.1 and v1.2 files are unchanged.

To regenerate a copy in an output directory from the repository root:

```sh
PUSH_TARGETS_V2_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-module --bin ck-callosum push_targets_v2_generated_vectors_match
```

Without the output variable the test compares against the checked-in bytes.
