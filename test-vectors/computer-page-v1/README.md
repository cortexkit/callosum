# Computer page and phone management, v1

`vectors.json` contains synthetic examples for the six phone operations on
`callosum`. The generator exercises Callosum's phone-serving code against test
devices, a local store, and scripted service replies. No live account, phone,
or computer participates. Never use any sample key outside testing.

A case names a scenario and lists its steps in order. A step records the
module, operation and JSON parameters, the effect ID for a mutation, and
the observed outcome. These are excerpts, not full federation frames or a
single session to replay. Error codes, not the sample error texts, determine
client behavior. A watch-open step records the first `notice`, which has the
same page as a read `reply`. `while_pending` shows traffic that arrived before
the enclosing step's terminal reply.

The signed unpair case includes the RFC 8785 bytes in `approval_statement_utf8`
(encode as UTF-8 without a newline) and the uncompressed SEC1 public key in
`approval_public_key_b64url`. The unsigned `approval_required` request and the
newly signed request use different effect IDs. The duplicate-wire example
shows the same ID being refused while the original is pending; it is not an
app resend.

For reproducible bytes, the generator pins `served_at_ms` and the approval
timestamp to a synthetic clock. It exercises signed unpair with the live page
clock, then canonicalizes and signs the published statement at the fixed time.
The fixed signature verifies, but the fixed request must not be sent to a live
computer: its approval is only valid at the sample time and for the sample
pairings.

A lost reply leaves the result unknown. The phone reads the page without
sending another unpair. A missing row is not evidence that the unpair
succeeded: a suspended device or a device under a restore hold is also absent.
Only the SDK's recovery process reconciles an unsettled change; the app does
not send it again.
The stale leave example is a negative test of the pairing check, not a retry
instruction: the phone discards unsent changes when its own pairing changes.

## Verify or regenerate

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib computer_page_vectors_match_production
COMPUTER_PAGE_VECTOR_OUTPUT=../../computer-page-output/vectors.json CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib generate_computer_page_vectors -- --ignored
(cd test-vectors/computer-page-v1 && shasum -a 256 -c SHA256SUMS)
python3 test-vectors/scan-vendored-ids.py
```

The generator requires a new output file. `SHA256SUMS` pins the README and
the JSON; publish a new version instead of overwriting released bytes.
