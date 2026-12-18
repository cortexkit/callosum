# Push-submit vectors v3.3

These cases add `confirmation_waiting` to the local push-submit contract.
The v3.2 vectors in `test-vectors/push-submit/` are unchanged. Each case in
`cases.json` names the request, pins the validation clock as `now_ms`, and
records the producer's `op_request` alongside the `worker_body` that Callosum
would forward or the local `refusal`. The clock and expiry are decimal Unix
milliseconds. The final case withdraws the alert with the same collapse id
after the alert's deadline. No case is a hosted-service or APNs reply.

The test generates the cases using the production `callosum.push_submit`
request validator and worker-body builder. The sealed frames exercise that
boundary; they are not ciphertext examples for a phone to open.

To regenerate a copy, set `PUSH_SUBMIT_V3_3_VECTOR_OUTPUT` to an output
directory and run:

```sh
cargo test --locked -p fed-module --bin ck-callosum push_submit_confirmation_v3_3_vectors_match_production
```

Without the output variable the test compares against the checked-in bytes.
