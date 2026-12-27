# Local federation caller outcomes, version 1

local-caller-outcomes-v2 has the cases of local-caller-outcomes-v1, with `causes` added.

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
`cargo test --locked -p fed-module --lib local_caller_outcomes`.
`SHA256SUMS` pins the published examples and this README.
