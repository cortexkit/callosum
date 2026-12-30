# The paired devices of a computer that moves to another account, version 12

`cases.json` shows the vault's read and watch of `self.confirmed_account_id`.
It is present while the computer is signed out if the account was confirmed
and the computer isn't outside the shared permissions. The watch omits it
while the computer is outside and tells the vault the new account after a yes.
The ck-bus read never has the member. Earlier sample versions are unchanged.

Generate the samples on Linux, from the repository root:

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only WRITE_PAIRED_DEVICES_V12_VECTORS="$PWD/paired-devices-v12-output.json" cargo test --locked -p fed-runtime --lib paired_devices_read::tests::vectors_match_production -- --exact
```
