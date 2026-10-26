# Live management catalog regression

`live-daemon-catalog.json` is cut down from the `ck --json catalog` output
captured on this computer's daemon on 2026-10-25. The unmodified capture
(53 modules, 12,629 lines) is in git history at commit `30f55b43` under the
same path. It contains module descriptions and schemas, not user records or
credentials. `phone-expose.json` is exactly the `expose_profiles.phone.expose`
array from the phone-session failure profile used on 2026-10-25 at
17:43–17:59 UTC, with one entry per line; device paths, peer identities, and
rendezvous configuration are omitted.

What the cut-down catalog keeps, copied unchanged from the capture:

- the seven modules the phone profile exposes, each with every exposed
  operation plus the first unexposed one (so the exposure filter still has
  something to drop), their management `config_schema`, `operation_delivery`
  for the kept operations, and their tool-provider and internal-service roles
  (reduced to one tool or one service operation each);
- astrocyte's whole management `config_schema`, all 23 schema operations, with
  the 31 signed and out-of-range integer bounds that caused the phone outage;
- insula, whose management surface is `stateless_parallel` (the rest are
  `module_managed`);
- four unexposed modules: cerebellum, with the tool schema carrying negative
  bounds, plexus, the one `serial` management surface, one `prefrontal-host:*`
  entry, whose id the local-module mapper rejects, and subc-mcp, which has no
  roles.

Dropped: the other 42 modules, unexposed operations and tools beyond the ones
above, `self_signals`, and `events` on unexposed modules. The phone profile
still exposes 83 operations across seven modules, including three astrocyte
operations; removing astrocyte's exposures leaves 80 operations across six
modules. The projected phone and computer snapshots carry the same modules,
operations and schemas, and have the same serialized lengths, as those built
from the full capture.

The tests wrap the catalog array in a daemon `catalog.list` response and run
the production decoder, local-module mapper, and peer snapshot builder.
Astrocyte's schema contains signed and out-of-range integer bounds that a
strict fed JSON decoder cannot accept on phones.
