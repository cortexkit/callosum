# Restore status and to-do tasks for paired apps

`cases.json` shows an empty, running, partial or completed restore; ticking
and unticking a task; a service refusal; and the three catalog entries a
release-proven phone receives. The status examples come from the CortexKit
service's `restore-run/v1` samples, with the done example's to-do list also
shown on the partial restore. The refusal is an example of a service error
with detail. All names and IDs are invented.

The test calls the production restore handlers with a pretend service and
projects the catalog through the same path a paired phone uses. By default it
compares the output and checksum to the checked-in files. To generate them:

```sh
CK_CALLOSUM_WRITE_RESTORE_STATUS_VECTORS="$PWD/test-vectors/restore-status-v1-pretag" \
  CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib restore_status_samples_and_paired_catalog
```

See [Restore status and to-do tasks](../../docs/push-wire.md#restore-status-and-to-do-tasks).
