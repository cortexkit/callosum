# fed-wire test vectors

`headers.jsonl` pins every peer-protocol header a fed-wire implementation must
parse, with exact field names and contracted terminal codes, generated from the
production builders in `crates/fed-core/src/session.rs`.

`module-error-relay.jsonl` pins the reserved-prefix exception: a module's
attempted `fed_busy` error and the serving relay's `executor_error` terminal.
`crates/fed-module/src/forwarder.rs` generates it through the production relay
path, and the serving and origin classifiers each consume the same vector.

`headers.jsonl` is consumed by `crates/fed-core/tests/rdv_wire.rs`
(`fed_wire_header_vectors_pin_every_field_name`), which rebuilds each header
through the production path and asserts byte-equality, so drift in either
direction fails.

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

Add a header to `headers.jsonl` and to the `built` map in the consumer, then
bump the pinned count. The count is asserted deliberately: a truncated or
partially written file must fail loudly rather than silently testing less.
Terminal code entries must use `bye_header`, the same builder used by the live
session driver; do not hand-author a parallel wire shape. For a relay vector,
run its ignored production-path generator and commit that output rather than
hand-authoring the expected terminal.
