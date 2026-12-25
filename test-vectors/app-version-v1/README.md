# The version of a paired phone or app (v1)

A phone or an app names its own version when it connects, in the optional hello
member `app_version` (fed-wire §6). Connected Devices keeps the last one and shows
it in the device's row (push-wire, `callosum.devices_read`). It is only what the app
says about itself, so never decide anything by it.

The production code of Connected Devices makes both files. Names, keys, addresses
and times are synthetic.

## `hello.json`

Each case has the `header` of a hello that a phone sends on its ordinary session,
and `app_version`, what the receiver reads from it. `null` means that it reads
nothing. The session opens in every case.

- `phone_with_app_version` and `phone_without_app_version`: the same hello with
  the member and without it.
- `phone_with_longest_app_version`: both strings have 32 characters, and
  `version` has every special character that is allowed.
- `ignored_...`: malformed members. The receiver goes on as if the member weren't
  there. It must not close the session.

## `devices-read.json`

Two complete replies of `callosum.devices_read`, for the same phone.
`callosum.devices_watch` sends the same objects.

- `known`: the row has `app_version` with `version`, `build` and `seen_ms`, a Unix
  time in milliseconds.
- `unknown`: the phone hasn't named a version, so the member is missing.

## Regeneration

From the repository root, write a copy into an output directory:

```sh
export APP_VERSION_VECTOR_OUTPUT="$PWD/vector-output"
cargo test --locked -p cortexkit-fed-core --lib session::app_version_tests::app_version_hello_vectors_match_production -- --exact
cargo test --locked -p fed-module --lib devices_watch::tests::app_version_row_vectors_match_production -- --exact
```

Without the environment variable, the same tests compare the committed files byte
for byte. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files. Publish
changed samples as a new version instead of editing these.
