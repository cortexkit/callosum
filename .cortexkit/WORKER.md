# Worker rules

## Mutation catalogue

Put new deliberate-break rows in a **new file** named
`mutations.d/<short-change-name>.toml`, not in `base.toml` or another change's
file. Edit an existing row only when your change moves its source anchor or
renames its test. Keep ids unique across the directory. Before delivering, run
`ckdev-mutate --catalogue mutations.d check --strict` via `runon: linux`
(never on the Mac; the check builds test targets).
