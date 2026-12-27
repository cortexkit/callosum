# Local federation caller outcomes, version 2

The cases of version 1, with `causes` added in `error.detail` wherever Connected
Devices can explain its own refusal. `code`, `message` and every member of
`detail` that version 1 has are the same. Errors of a module have no `causes`
from Connected Devices. The relayed cases answer a change, so an outcome that
nobody knows says `started: "unknown"` there; the answer to a read leaves
`started` out.

`started` can say more than `class`. The class belongs to the code, whichever
way it came; `started` belongs to this one answer. So `fed_not_exposed` and
`fed_target_unavailable` are `possibly forwarded`, but as the direct answer to a
call they prove that it didn't run, and their cause says `started: "no"`.

These examples show JSON error bodies returned to a local tool or management
caller of a `fed:<fingerprint>:<module>` provider. They are not peer wire frames
and do not cover errors created by the local routing transport. The
[local caller table](../../docs/fed-wire.md#881-error-outcomes-for-local-callers-of-a-re-export)
defines the classes and when a retry is safe.

`cases.json` has a `cases` array. Each entry contains an `error` object and a
`class` (`never sent`, `possibly forwarded`, or `module answer`). There is one
example per federation code or reserved-code wrapper, plus `invalid_argument`
as an example of a module-defined code. `class` annotates the example; it is
not part of the error body. Run retry decisions on the top-level `error.code`,
never on `error.message` or a nested code. An unknown code is not proof that
a change was never sent.

Messages illustrate one possible response per code; they are not stable
identifiers. Some outcomes are produced by exercising local admission or
error relay; cases that need a separate serving setup use representative
inputs. The restricted-route diagnostic substitutes a generic message for
the live one. All peer names, module names and change IDs shown are examples.

The production-comparison test is
`cargo test --locked -p fed-runtime --lib local_caller_outcomes`.
`SHA256SUMS` pins the published examples and this README.
