# Confirming an account move, version 1

`cases.json` shows `callosum.shared_permissions_use` for a direct caller.
A yes to the account question includes `pair_again`, even if the list is
empty. The device names are sorted, with `Unnamed device` for a device that
has no name. Before joining, pass the target `account`; the approval applies
only to a sign-in to that account. A decline or no answer makes no change.
No question is asked when there is nothing to confirm.

Generate the samples on Linux, from the repository root:

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only WRITE_SHARED_PERMISSIONS_USE_VECTORS="$PWD/shared-permissions-use-v1-output.json" cargo test --locked -p fed-runtime --lib fleet_carrier::tests::removed_tests::shared_permissions_use_account_move_vectors_match_production -- --exact
```
