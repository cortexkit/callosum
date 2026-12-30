# Main computer change samples, version 2

`cases.json` shows `callosum.hub_move` with target admission, including refused
selections and confirmed rejoin. [Version 1](../hub-move-v1/README.md) still
describes the legacy path. The current rules are in the [wire contract](../../docs/push-wire.md).

Each named case has the operation, request `params`, and the handler's `reply`
or `error` body. `prompt` is the English text of the question, when asked.
`agents_and_projects` shows observed calls to the scripted provider, with the
random request key replaced by `0123456789abcdef0123456789abcdef`.
Activation is on except where `activation` is explicitly `false`.

Use the error code and documented detail members, not the English message, to
handle a refusal. All identities and names in these samples are synthetic.

The production handlers generate these cases in the same test as
[hub-set-v5](../hub-set-v5/README.md). See that README for the check and
regeneration commands. `SHA256SUMS` records the JSON and README digests;
`test-vectors/scan-vendored-ids.py` pins all three files.
