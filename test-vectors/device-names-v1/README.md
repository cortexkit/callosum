# One name once in an account, v1

`device-names.json` is copied byte for byte from `cortexkit-cloud`, tag
`device-names-v1`. The account service recorded it through its real routes:
devices that join with a name that another one has, a device that signs in again
after a rename, and renames to a free and to a taken name. Each rename has the
name before it, the request, the reply with the `CK-Device-Name` header where the
service stored another name, and the stored name.

The rules are in [rdv-wire](../../docs/rdv-wire.md) §3.1 and §3.5.1.
