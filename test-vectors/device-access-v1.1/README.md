# Device-access vectors v1.1

`catalog-metadata.json` captures `callosum.device_access_read` with two
catalogs: one from an older daemon that omits the operation metadata maps,
and one with titles, groups, and requirements. The fixture goes through
the catalog client, device-access adapter, and local read handler.

A requirement names an operation on exactly one catalog surface. If the
name matches both surfaces or neither, the response has `surface: null`
and the dependent operation is unavailable. Titles and groups apply to
both surfaces when the name matches both. Unknown group members are ignored;
if a name is listed in several groups, the lowest group ID wins.

The original [v1 vectors](../device-access-v1/) are unchanged. To generate
this sample before publication, run:

```sh
WRITE_DEVICE_ACCESS_VECTORS=1 cargo test --locked -p fed-module --lib device_access_catalog_metadata_drives_read_and_save
```

Without the flag, the test compares the checked-in sample byte for byte.
