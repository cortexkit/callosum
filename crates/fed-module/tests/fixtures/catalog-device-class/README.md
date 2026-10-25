# Live management catalog regression

`live-daemon-catalog.json` is the unmodified `ck --json catalog` captured on
2026-10-25. It contains module descriptions and
schemas, not user records or credentials. `phone-expose.json` is exactly the
`expose_profiles.phone.expose` array from the phone-session failure profile used
on 2026-10-25 at 17:43–17:59 UTC;
device paths, peer identities, and rendezvous configuration are omitted.

The tests wrap the catalog array in a daemon `catalog.list` response and run
the production decoder, local-module mapper, and peer snapshot builder. The
phone profile exposes 83 operations across seven modules, including three
astrocyte operations. Removing astrocyte's exposures leaves 80 operations
across six modules. Astrocyte's schema contains signed and out-of-range integer
bounds that a strict fed JSON decoder cannot accept on phones.
