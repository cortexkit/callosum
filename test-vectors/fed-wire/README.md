# fed-wire test vectors

`headers.jsonl` pins the original fed-wire §8.8 peer-protocol headers, including
exact field names and terminal response codes. `effects-v2.jsonl` pins headers
for batched effect-status queries and replies, confirmed results, and
confirmation ranges on calls and keepalives. Both are generated from the
production builders in `crates/fed-core/src/session.rs`. External consumers
can pin the effects-v2 vectors by git tag `fed-wire-vectors/effects-v2-r1`.

`module-error-relay.jsonl` pins the reserved-prefix exception: a module's
attempted `fed_busy` error and the serving relay's `executor_error` terminal.
`crates/fed-module/src/forwarder.rs` generates it through the production relay
path, and the serving and origin classifiers each consume the same vector.

`host-refusal-hint.jsonl` pins the closed host-refusal hint a serving relay
may put in `detail` on an unledgered `fed_target_unavailable` (fed-wire §8.5,
r6.4). Each row holds the daemon's `route.open` refusal (or `null` for a
failure that was not a refusal), the terminal the serving relay emits, and an
`absent` list of strings from the refusal (the unprovided capability's name,
the host message, an unknown reason) that must not appear in the terminal
body. `crates/fed-module/src/forwarder.rs`
(`host_refusal_vector_matches_production_relay`) rebuilds every row through
the production classifier and relay and checks the `absent` list; regenerate
with the ignored `print_generated_host_refusal_vectors` test.

`verification-code.jsonl` pins the pairing verification code (fed-wire §4):
v1 whenever either machine id is absent, v2 when both are present, and the
same code from either side. Its header comment states the exact byte encoding.
`crates/fed-core/src/identity.rs`
(`verification_code_vectors_match_the_production_function`) recomputes every
row; regenerate with the ignored `print_generated_verification_code_vectors`
test and commit its output.

`hello-identity.jsonl` pins the three optional hello identity fields (fed-wire
§6): `machine_id` (r6.5), and the r6.6 `key_record` (a map from kind to
`{pub, version}`, each key carrying its own version as a decimal string) and
`key_record_seen` (a map from kind to the version held of the receiver's key).
Rows without `refusal` are hellos the production builder emits and a receiver
must accept, reading the three fields back as written; rows with `refusal`
replace one field with a value outside exactly one bound, or with the r6.5
shape r6.6 replaced, and must fail the hello with `fed_limits_unsupported`. A
kind named twice is not a row: it is a duplicate JSON key, which the strict
header parser refuses before any bound is checked.
`crates/fed-core/src/session.rs`
(`hello_identity_vectors_match_the_production_builder`) rebuilds every row and
runs each through the real hello exchange; regenerate with the ignored
`print_generated_hello_identity_vectors` test and commit its output.

`headers.jsonl` is consumed by `crates/fed-core/tests/it/rdv_wire.rs`
(`fed_wire_header_vectors_pin_every_field_name`, pinned at 17 headers, 5 of
which carry the terminal kind field `k`). `effects-v2.jsonl` has its own loader
in the same test file (`fed_wire_effects_v2_vectors_pin_item_fields_and_query_ids`, pinned at 6
headers). Both rebuild each header through the production path and assert
byte-equality, so drift in either direction fails.

## Why this directory exists

An external client read a terminal frame's kind under `kind` where the wire
writes `k`. Both spellings are plausible, both parse, and the wrong one fails
*silently*: the reader misses every terminal, takes its fallback path, and no
mutation ever settles. It cost three people a night, and nothing here would have
caught it — every vector in the repo was `rdv-wire`, the cloud plane, while the
peer protocol an external implementation actually has to speak had none at all.

The lesson generalizes past this one field. A shared type or a shared CI checks
same-repo consumers; a cross-repo consumer is checked by nothing but a fixture.
So the fixture has to pin the *names*, not only the shapes.

## Adding a vector

Add a legacy header to `headers.jsonl` and to the `built` map in
`fed_wire_header_vectors_pin_every_field_name`, then bump its pinned count.
The binary-reply row is printed from `call_frame_header` by
`cargo test -p fed-core --test it print_generated_binary_reply_header_vector -- --ignored --nocapture`;
copy its `BINARY_REPLY_VECTOR=` output into `headers.jsonl`, without the prefix.
For an effects-v2 header, update the production-builder cases in
`effects_v2_vectors`, run the ignored `print_generated_effects_v2_vectors`
test with `REGENERATE_VECTORS=1` to regenerate `effects-v2.jsonl` (without
it the test only checks the file), and bump its own count in
`fed_wire_effects_v2_vectors_pin_item_fields_and_query_ids`. The counts are
asserted deliberately: a truncated or partially written file must fail loudly
rather than silently testing less. Consumers vendor effects-v2 vectors at
`fed-wire-vectors/effects-v2-r1`.

Terminal code entries must use `bye_header`, the same builder used by the live
session driver; do not hand-author a parallel wire shape. For a relay vector,
run its ignored production-path generator and commit that output rather than
hand-authoring the expected terminal.
