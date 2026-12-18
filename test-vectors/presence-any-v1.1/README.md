# Any-device operator presence v1.1

`cases.json` records notice bodies, answers, and request status replies from
Connected Devices. These examples are not complete federation frames. The
keys, request IDs, and timestamps are test values. The test substitutes a fixed
reference key (`42` repeated 32 times); a running computer uses a fresh random
key instead.

| Case | What it shows |
| --- | --- |
| `answered_by_late_watch` | The computer holds the request with no watch open. The late watch receives `request_id` and `request_ref`. The device signs and answers using the unchanged presence statement. The terminal notice has the same reference. |
| `answer_not_replayed` | Reopening an opted-in watch after answering does not replay the request. |
| `expires_disconnected` | An eligible device never connects. The daemon gets `timed_out` at the request's expiry. |
| `repaired_device_not_replayed` | The phone re-pairs while a request is held. Its new opted-in watch receives no notice and its status query returns `unknown`. |
| `targeted_only_clears_opt_in` | Opening a plain watch clears the earlier opt-in. The next request receives `not_connected`. |
| `no_eligible_device` | With no eligible opted-in device the daemon gets `not_connected` immediately. |
| `status` | The same bound reference returns `open` and then `ended`. An unrecognized reference returns `unknown`. No reply carries a summary or outcome. |

The signed statement is unchanged: `request_ref` is for matching an alert to a
watch notice and querying the requesting computer, not part of any answer.
See `../presence-any-v1/` for the original signed statements and refusal cases.

Verify the production comparison with:

```sh
cargo test --locked -p fed-module --lib presence_hold_vectors_match_production
```

To regenerate into a scratch directory, set `PRESENCE_HOLD_VECTOR_OUTPUT` to
its absolute path when running the comparison. Publish changed examples as a
new version rather than changing the released sample bytes.
