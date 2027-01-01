# Whether Alfonso on an added computer may join the account by itself

`cases.json` has the optional `self.own_app` of `callosum.devices_read` and
`callosum.devices_watch` in its three states. The rest of `self` is left out.

- Missing: this computer wasn't added with a code, or the account allows no app
  of it any more. The app signs in as usual.
- `continue`: added with a code, but nobody has pressed Continue here yet.
- `ready`: the app can ask with `callosum.companion_authorize`.

The test in `crates/fed-runtime/src/devices_read.rs` compares the file with what
the program says, and writes it if `WRITE_OWN_APP_STATE_VECTORS` is set.
`SHA256SUMS` pins both files.
