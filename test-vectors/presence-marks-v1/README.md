# Presence watch marks, v1

`cases.json` records the notice bodies of a `callosum.presence_watch` opened
with `"marks": true`, as Connected Devices sends them. A computer supports the
member if its hello on the session lists `presence-marks-v1` (`hello_feature`).
These examples are not complete federation frames. The keys, request IDs,
reference key (`42` repeated 32 times) and timestamps are test values.

Each entry in `notices` has the notice body in `notice`, and in
`computer_time_ms` the computer's clock when it sent the notice.

| Case | What it shows |
| --- | --- |
| `watch` | Three requests are open when the device opens the watch: one for this device, one for any device, and a full review. The watch replays them, sends `{"replayed":true}` once, then sends a request that starts later, and the end of that request after its approval. |
| `nothing_to_replay` | No request is open, so the mark is the first notice. |

- `remaining_ms` is in every request notice. It is `expires_at_ms` less
  `computer_time_ms`. The three requests started 12,345 ms before this watch
  opened, so their first notices, on an earlier watch, had 290,000.
- The mark has no other member. It comes after the last replayed request and
  before every request that starts later.
- The samples list the replayed requests by request ID. A computer replays them
  in no particular order.
- `remaining_ms` is not part of the signed statement, and an `ended` notice does
  not have it. See `../presence-v1/`, `../presence-any-v1.1/` and
  `../presence-review-vectors-v1.0/` for statements, answers, and the notices of
  watches without `marks`.

Verify the production comparison with:

```sh
cargo test --locked -p fed-module --lib presence_marks_vectors_match_production
```

To regenerate into a scratch directory, set `PRESENCE_MARKS_VECTOR_OUTPUT` to
its absolute path when running the comparison. Publish changed examples as a
new version rather than changing the released sample bytes.
