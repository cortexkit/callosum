# Local push-submit vectors

`requests.json` contains the production-built worker body for each kind.
`refusals.json` contains locally rejected params and their named-field error.
`responses.json` contains worker outcomes and local transport/HTTP outcomes.

These files are generated, not hand-authored. Regenerate with:

```sh
UPDATE_PUSH_SUBMIT_VECTORS=1 cargo test --locked -p fed-module --bin ck-callosum push_submit_generated_vectors_match
```

Without the environment variable, that test fails on any checked-in mismatch.
No tags are assigned here.
